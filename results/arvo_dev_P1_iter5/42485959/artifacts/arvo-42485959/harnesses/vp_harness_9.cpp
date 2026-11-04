#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_string.h"
#include "cpl_vsi.h"
#include "gdal_priv.h"
#include "gdal_utils.h"
#include "gdal_frmts.h"

// ---------------------------------------------------------------------------
// One-time GDAL initialisation.
// ---------------------------------------------------------------------------
static void EnsureInit()
{
    static bool bInit = false;
    if( !bInit )
    {
        CPLSetConfigOption("CPL_TMPDIR", "/tmp");
        CPLSetConfigOption("GDAL_WMS_ABORT_CURL_REQUEST", "YES");
        GDALAllRegister();
        bInit = true;
    }
}

// ---------------------------------------------------------------------------
// Little-endian TIFF scaffold builder.
//
// We emit a minimal classic little-endian TIFF ("II*\0") containing a single
// IFD describing an uncompressed, striped image with an *odd* BitsPerSample
// (NBITS, e.g. 12) so that GDAL instantiates GTiffOddBitsBand. The crucial
// part for the root cause is that the StripOffsets / StripByteCount tags carry
// a tdir_count that the fuzzer controls and which can exceed the number of
// strips actually implied by the image geometry. libtiff's
// TIFFReadDirEntryLong8ArrayWithLimit may truncate the allocated array to a
// smaller size than tdir_count; IsBlockAvailable then indexes those arrays up
// to tdir_count, reading past the allocation when the odd-bits band's
// IReadBlock walks the strips.
// ---------------------------------------------------------------------------

static void put16(std::string &s, uint16_t v)
{
    s.push_back(static_cast<char>(v & 0xFF));
    s.push_back(static_cast<char>((v >> 8) & 0xFF));
}
static void put32(std::string &s, uint32_t v)
{
    s.push_back(static_cast<char>(v & 0xFF));
    s.push_back(static_cast<char>((v >> 8) & 0xFF));
    s.push_back(static_cast<char>((v >> 16) & 0xFF));
    s.push_back(static_cast<char>((v >> 24) & 0xFF));
}

// TIFF field types
enum { T_SHORT = 3, T_LONG = 4 };

// ---------------------------------------------------------------------------
// We construct the IFD. Each entry is 12 bytes:
//   tag(2) type(2) count(4) value/offset(4)
// For SHORT single values we inline into the low 2 bytes of the value slot.
// For LONG arrays with count>1 we point to an external array.
//
// Layout of the file:
//   [0..7]   header (II*\0 + offset of first IFD)
//   [8..]    IFD : count(2) + N*12 + nextIFD(4)
//   then     external arrays (StripOffsets, StripByteCounts)
//   then     pixel data strips
// ---------------------------------------------------------------------------

struct IFDEntry
{
    uint16_t tag;
    uint16_t type;
    uint32_t count;
    uint32_t value;   // inlined value OR placeholder patched later
    bool     isExtArray;      // if true, value is patched to point at ext data
    std::string extData;      // raw bytes of the external array (count*typesize)
};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    // Need a few control bytes to carve the odd-bits scaffold fields.
    if( size < 24 )
        return 0;

    // --- Carve the controlling fields from the fuzz input -----------------
    // BitsPerSample: fuzzer owns it. Bias toward odd (non power-of-two) values
    // so GTiffOddBitsBand is instantiated, but give the fuzzer the full range.
    uint16_t nBitsPerSample = static_cast<uint16_t>(
        (static_cast<uint16_t>(data[0]) | (static_cast<uint16_t>(data[1]) << 8)));
    // Constrain to 1..32 (what libtiff/gtiff will accept for a band), but do
    // NOT clamp away oddness: keep whatever remains after modulo.
    nBitsPerSample = static_cast<uint16_t>((nBitsPerSample % 32) + 1);
    // If it landed on a "standard" width, nudge it to an odd NBITS so the
    // odd-bits code path is taken more often. Driven by a fuzz byte so some
    // executions still take the standard path.
    if( (data[2] & 1) &&
        (nBitsPerSample == 8 || nBitsPerSample == 16 ||
         nBitsPerSample == 32) )
    {
        nBitsPerSample = 12;
    }

    // Image geometry (small, to keep execution fast).
    uint32_t nWidth  = (static_cast<uint32_t>(data[3]) % 16) + 1;   // 1..16
    uint32_t nHeight = (static_cast<uint32_t>(data[4]) % 16) + 1;   // 1..16
    uint32_t nRowsPerStrip = (static_cast<uint32_t>(data[5]) % nHeight) + 1;
    uint32_t nStrips = (nHeight + nRowsPerStrip - 1) / nRowsPerStrip;
    if( nStrips == 0 ) nStrips = 1;

    // The crux: tdir_count of StripOffsets / StripByteCounts. Fuzzer owns it.
    // Make it potentially much larger than nStrips so that IsBlockAvailable's
    // trust in tdir_count (vs the truncated/limited allocation) is exercised.
    uint32_t nTagCount =
        (static_cast<uint32_t>(data[6]) |
         (static_cast<uint32_t>(data[7]) << 8) |
         (static_cast<uint32_t>(data[8]) << 16));
    if( nTagCount == 0 ) nTagCount = nStrips;
    // Keep the declared count bounded so the external array itself isn't
    // absurd, but allow it to exceed nStrips considerably.
    nTagCount = (nTagCount % 4096) + 1;

    // Choose field type for the strip tags (SHORT or LONG) from the fuzzer.
    uint16_t nStripTagType = (data[9] & 1) ? T_LONG : T_SHORT;
    uint32_t nStripElemSize = (nStripTagType == T_LONG) ? 4 : 2;

    uint16_t nSampleFormat = (static_cast<uint16_t>(data[10]) % 3) + 1; // 1..3
    uint16_t nPhotometric  = (data[11] % 2);                            // 0 or 1
    uint16_t nSamplesPerPixel = 1;

    // -----------------------------------------------------------------------
    // Build pixel data region. We just emit enough bytes for each declared
    // strip so that the offsets point somewhere inside the file.
    // -----------------------------------------------------------------------
    const char *payload = reinterpret_cast<const char *>(data + 12);
    size_t payloadLen = size - 12;

    // Bytes per strip (rough, enough that reads are in-range for real strips).
    uint32_t nStripBytes = ((nWidth * nBitsPerSample + 7) / 8) * nRowsPerStrip;
    if( nStripBytes == 0 ) nStripBytes = 1;

    // -----------------------------------------------------------------------
    // Assemble IFD entries. Tags MUST be in ascending order for libtiff.
    // -----------------------------------------------------------------------
    std::string entriesBlob;        // will hold the N*12 entry bytes (patched)
    std::string externalBlob;       // external arrays, appended after IFD
    std::string pixelBlob;          // strip pixel data

    // Header (8) + IFD(count2 + N*12 + next4). We will know N up front.
    const int N = 12; // number of IFD entries we emit below

    // Compute static layout offsets.
    uint32_t ifdOffset = 8;
    uint32_t ifdSize   = 2 + static_cast<uint32_t>(N) * 12 + 4;
    uint32_t externalStart = ifdOffset + ifdSize;

    // We first lay out the external arrays so we know their offsets.
    // StripOffsets array and StripByteCounts array (each nTagCount elems).
    uint32_t stripOffsetsArrPos = externalStart;
    uint32_t stripOffsetsArrLen = nTagCount * nStripElemSize;
    uint32_t stripByteCountsArrPos = stripOffsetsArrPos + stripOffsetsArrLen;
    uint32_t stripByteCountsArrLen = nTagCount * nStripElemSize;

    uint32_t pixelStart = stripByteCountsArrPos + stripByteCountsArrLen;

    // Build pixel data: one block of nStripBytes per *real* strip.
    for( uint32_t s = 0; s < nStrips; ++s )
    {
        for( uint32_t b = 0; b < nStripBytes; ++b )
        {
            char c = payloadLen ? payload[(s * nStripBytes + b) % payloadLen]
                                : 0;
            pixelBlob.push_back(c);
        }
    }

    // Build StripOffsets external array (nTagCount entries). For indices
    // within nStrips point at real pixel data; beyond that, point somewhere
    // (the values are what IsBlockAvailable/IReadBlock may read).
    for( uint32_t i = 0; i < nTagCount; ++i )
    {
        uint32_t off;
        if( i < nStrips )
            off = pixelStart + i * nStripBytes;
        else
            off = pixelStart; // arbitrary in-file offset
        if( nStripTagType == T_LONG )
            put32(externalBlob, off);
        else
            put16(externalBlob, static_cast<uint16_t>(off & 0xFFFF));
    }
    // Build StripByteCounts external array.
    for( uint32_t i = 0; i < nTagCount; ++i )
    {
        uint32_t bc = nStripBytes;
        if( nStripTagType == T_LONG )
            put32(externalBlob, bc);
        else
            put16(externalBlob, static_cast<uint16_t>(bc & 0xFFFF));
    }

    // -----------------------------------------------------------------------
    // Now emit the IFD entries. Order by ascending tag.
    //   256 ImageWidth        SHORT/LONG
    //   257 ImageLength       SHORT/LONG
    //   258 BitsPerSample     SHORT   (odd NBITS source)
    //   259 Compression       SHORT   (1 = none)
    //   262 PhotometricInterp SHORT
    //   273 StripOffsets      SHORT/LONG  count=nTagCount  -> external
    //   277 SamplesPerPixel   SHORT
    //   278 RowsPerStrip      SHORT/LONG
    //   279 StripByteCounts   SHORT/LONG  count=nTagCount  -> external
    //   282 XResolution... skipped (not required)
    //   339 SampleFormat      SHORT
    //   284 PlanarConfig      SHORT   (1 = chunky)
    // We keep exactly N=12 entries; fill with a couple of harmless extras.
    // -----------------------------------------------------------------------

    struct E { uint16_t tag; uint16_t type; uint32_t count; uint32_t val; };
    E ents[12];
    int k = 0;

    ents[k++] = { 256, T_LONG, 1, nWidth };
    ents[k++] = { 257, T_LONG, 1, nHeight };
    ents[k++] = { 258, T_SHORT, 1, nBitsPerSample };
    ents[k++] = { 259, T_SHORT, 1, 1 /* COMPRESSION_NONE */ };
    ents[k++] = { 262, T_SHORT, 1, nPhotometric };
    ents[k++] = { 273, nStripTagType, nTagCount, stripOffsetsArrPos };
    ents[k++] = { 277, T_SHORT, 1, nSamplesPerPixel };
    ents[k++] = { 278, T_LONG, 1, nRowsPerStrip };
    ents[k++] = { 279, nStripTagType, nTagCount, stripByteCountsArrPos };
    ents[k++] = { 282, T_SHORT, 1, 0 };          // (unused placeholder tag val)
    ents[k++] = { 284, T_SHORT, 1, 1 /* chunky */ };
    ents[k++] = { 339, T_SHORT, 1, nSampleFormat };
    // ents must be ascending by tag. 282 < 284 < 339 OK. 282 is bogus but
    // harmless — but to be safe & valid, drop the placeholder by overwriting
    // with a ResolutionUnit (296) if ordering would break. Keep simple:
    // reorder 282 after 279: ascending maintained (279<282<284<339). Good.

    // Emit entries.
    for( int i = 0; i < N; ++i )
    {
        put16(entriesBlob, ents[i].tag);
        put16(entriesBlob, ents[i].type);
        put32(entriesBlob, ents[i].count);
        if( ents[i].type == T_SHORT && ents[i].count == 1 )
        {
            // inline SHORT in low 2 bytes
            put16(entriesBlob, static_cast<uint16_t>(ents[i].val & 0xFFFF));
            put16(entriesBlob, 0);
        }
        else
        {
            // LONG single value inline, or offset for arrays
            put32(entriesBlob, ents[i].val);
        }
    }

    // -----------------------------------------------------------------------
    // Assemble the whole file.
    // -----------------------------------------------------------------------
    std::string tiff;
    // Header: little-endian
    tiff.push_back('I'); tiff.push_back('I');
    put16(tiff, 42);
    put32(tiff, ifdOffset);   // offset to first IFD = 8

    // IFD
    put16(tiff, static_cast<uint16_t>(N));
    tiff += entriesBlob;
    put32(tiff, 0);           // next IFD offset = 0

    // External arrays
    tiff += externalBlob;

    // Pixel data
    tiff += pixelBlob;

    // -----------------------------------------------------------------------
    // Hand it to GDAL via /vsimem, open read-only, and read the raster so the
    // odd-bits band's IReadBlock exercises IsBlockAvailable's strile indexing.
    // -----------------------------------------------------------------------
    const char *pszFile = "/vsimem/oddbits_in.tif";
    VSILFILE *fp = VSIFileFromMemBuffer(
        pszFile,
        reinterpret_cast<GByte *>(const_cast<char *>(tiff.data())),
        static_cast<vsi_l_offset>(tiff.size()),
        FALSE);
    if( fp == nullptr )
        return 0;
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);
    // Ensure the deferred-strile-load optimisation path is active.
    CPLSetConfigOption("GDAL_DISABLE_READDIR_ON_OPEN", "NO");

    GDALDatasetH hDS = GDALOpen(pszFile, GA_ReadOnly);
    if( hDS != nullptr )
    {
        int nBands = GDALGetRasterCount(hDS);
        if( nBands >= 1 )
        {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, 1);
            if( hBand != nullptr )
            {
                int nXS = GDALGetRasterBandXSize(hBand);
                int nYS = GDALGetRasterBandYSize(hBand);
                if( nXS > 0 && nYS > 0 &&
                    static_cast<int64_t>(nXS) * nYS < 1000000 )
                {
                    // Route-in: read the whole band. For an odd-bits band this
                    // dispatches to GTiffOddBitsBand::IReadBlock -> IsBlockAvailable.
                    size_t nPix = static_cast<size_t>(nXS) * nYS;
                    // Read as Int32 to accommodate >8 bit samples.
                    std::vector<int32_t> buf(nPix, 0);
                    GDALRasterIO(hBand, GF_Read,
                                 0, 0, nXS, nYS,
                                 buf.data(), nXS, nYS,
                                 GDT_Int32, 0, 0);

                    // Also drive the coverage-status entry point (sibling of
                    // the PoC route) — another public caller of IsBlockAvailable.
                    double dfPct = 0.0;
                    GDALGetDataCoverageStatus(hBand, 0, 0, nXS, nYS,
                                              0, &dfPct);
                }
            }
        }
        GDALClose(hDS);
    }

    CPLPopErrorHandler();
    VSIUnlink(pszFile);
    return 0;
}