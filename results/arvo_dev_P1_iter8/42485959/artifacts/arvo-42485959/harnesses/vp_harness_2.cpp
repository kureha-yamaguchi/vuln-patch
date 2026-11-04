#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_string.h"
#include "cpl_vsi.h"
#include "gdal_priv.h"
#include "gdal_utils.h"
#include "gdal_frmts.h"

// ---------------------------------------------------------------------------
// This harness targets H2: GTiffOddBitsBand::IReadBlock -> IsBlockAvailable.
//
// We synthesize a little-endian classic TIFF directly in memory with:
//   - BitsPerSample set to an odd value (fuzzer-controlled, e.g. 12) so the
//     GTiff driver routes band reads through GTiffOddBitsBand::IReadBlock;
//   - StripOffsets / StripByteCounts tags whose tdir_count is oversized
//     (fuzzer-controlled) relative to the actual on-disk arrays and the number
//     of strips derived from image dimensions / rows-per-strip.
//
// The deferred-strile fill path can then allocate strip arrays shorter than the
// tag count, and IsBlockAvailable indexes td_stripoffset[nBlockId] past the
// heap allocation. We then open with GDALOpen and read bands so this IReadBlock
// variant is exercised.
// ---------------------------------------------------------------------------

namespace {

void put16(std::vector<uint8_t>& v, uint16_t x)
{
    v.push_back(static_cast<uint8_t>(x & 0xff));
    v.push_back(static_cast<uint8_t>((x >> 8) & 0xff));
}

void put32(std::vector<uint8_t>& v, uint32_t x)
{
    v.push_back(static_cast<uint8_t>(x & 0xff));
    v.push_back(static_cast<uint8_t>((x >> 8) & 0xff));
    v.push_back(static_cast<uint8_t>((x >> 16) & 0xff));
    v.push_back(static_cast<uint8_t>((x >> 24) & 0xff));
}

// TIFF field types
const uint16_t TIFFTYPE_SHORT = 3;
const uint16_t TIFFTYPE_LONG  = 4;

// TIFF tags
const uint16_t TAG_IMAGEWIDTH      = 256;
const uint16_t TAG_IMAGELENGTH     = 257;
const uint16_t TAG_BITSPERSAMPLE   = 258;
const uint16_t TAG_COMPRESSION     = 259;
const uint16_t TAG_PHOTOMETRIC     = 262;
const uint16_t TAG_STRIPOFFSETS    = 273;
const uint16_t TAG_SAMPLESPERPIXEL = 277;
const uint16_t TAG_ROWSPERSTRIP    = 278;
const uint16_t TAG_STRIPBYTECOUNTS = 279;
const uint16_t TAG_PLANARCONFIG    = 284;
const uint16_t TAG_SAMPLEFORMAT    = 339;

void writeEntry(std::vector<uint8_t>& v, uint16_t tag, uint16_t type,
                uint32_t count, uint32_t value)
{
    put16(v, tag);
    put16(v, type);
    put32(v, count);
    put32(v, value);
}

} // namespace

extern "C" int LLVMFuzzerInitialize(int* /*argc*/, char*** /*argv*/)
{
    CPLSetConfigOption("CPL_TMPDIR", "/tmp");
    GDALAllRegister();
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static bool bInit = false;
    if( !bInit )
    {
        GDALAllRegister();
        bInit = true;
    }

    // Carve controlling fields from the fuzz bytes.
    // Minimum to have anything meaningful.
    if( size < 16 )
        return 0;

    // Fuzzer owns bit depth (the odd-bits path trigger).
    uint16_t nBitsPerSample = static_cast<uint16_t>(data[0]);
    if( nBitsPerSample == 0 )
        nBitsPerSample = 12; // default odd value
    // keep it in a plausible range libtiff accepts
    nBitsPerSample = static_cast<uint16_t>(nBitsPerSample % 33);
    if( nBitsPerSample == 0 )
        nBitsPerSample = 12;

    // Image dimensions (small to keep it fast). These control td_nstrips.
    uint16_t nWidth  = static_cast<uint16_t>((data[1] | (data[2] << 8)) % 64);
    uint16_t nHeight = static_cast<uint16_t>((data[3] | (data[4] << 8)) % 64);
    if( nWidth == 0 )  nWidth = 1;
    if( nHeight == 0 ) nHeight = 1;

    // Rows per strip (controls number of strips vs tag count).
    uint16_t nRowsPerStrip = static_cast<uint16_t>(data[5]);
    if( nRowsPerStrip == 0 )
        nRowsPerStrip = 1;
    if( nRowsPerStrip > nHeight )
        nRowsPerStrip = nHeight;

    // The oversized tag count for StripOffsets/StripByteCounts.
    // Fuzzer owns this fully (give it the whole range).
    uint32_t nStripTagCount =
        static_cast<uint32_t>(data[6]) |
        (static_cast<uint32_t>(data[7]) << 8) |
        (static_cast<uint32_t>(data[8]) << 16) |
        (static_cast<uint32_t>(data[9]) << 24);
    // Keep the inline-written arrays reasonable but let the declared count be
    // anything (that's the bug trigger: declared count >> actual data).
    if( nStripTagCount == 0 )
        nStripTagCount = 1;

    // Actual number of strips derived from image geometry.
    uint32_t nStripsReal =
        (static_cast<uint32_t>(nHeight) + nRowsPerStrip - 1) / nRowsPerStrip;
    if( nStripsReal == 0 )
        nStripsReal = 1;

    // Type of the strip tags - fuzzer-controlled between SHORT and LONG.
    uint16_t nStripType = (data[10] & 1) ? TIFFTYPE_LONG : TIFFTYPE_SHORT;

    uint16_t nSamplesPerPixel = 1;
    uint16_t nPhotometric = 1; // BlackIsZero

    // Build the TIFF.
    std::vector<uint8_t> tif;

    // --- Header (little-endian classic TIFF) ---
    tif.push_back('I');
    tif.push_back('I');
    put16(tif, 42);
    // Offset to first IFD - we place it after a small pixel data region.
    // We'll fix it up once we know layout.

    // Reserve header offset slot; fill later.
    size_t ifdOffsetPos = tif.size();
    put32(tif, 0); // placeholder

    // --- Pixel data region (tiny) ---
    // Some bytes so strip offsets can point somewhere valid.
    size_t pixelDataOffset = tif.size();
    const size_t nPixelBytes = 256;
    for( size_t i = 0; i < nPixelBytes; i++ )
        tif.push_back(static_cast<uint8_t>(i));

    // --- external arrays for strip offsets / byte counts ---
    // We write arrays that are SHORTER than the declared tag count, mirroring
    // the deferred-fill shortness. But for TIFF validity the tag count must
    // match the array length we actually write if stored externally.
    //
    // To exercise the bug we rely on: declared tag count (what IsBlockAvailable
    // trusts via tdir_count) being large, while the number of entries libtiff
    // actually materializes can be smaller than td_nstrips. We store the arrays
    // inline when count==1, else external.
    //
    // We write exactly nStripTagCount entries of the chosen type so the file is
    // parseable, but we keep nStripTagCount capped to avoid huge allocations in
    // the fuzzer itself (the kernel path still trusts tdir_count against the
    // actually-allocated short array from the deferred fill).
    if( nStripTagCount > 4096 )
        nStripTagCount = 4096;

    size_t stripOffsetsArrPos = 0;
    size_t stripByteCountsArrPos = 0;
    uint32_t stripOffsetsInline = 0;
    uint32_t stripByteCountsInline = 0;
    bool offsetsExternal = (nStripTagCount > 1);
    bool bcExternal = (nStripTagCount > 1);

    size_t entrySize = (nStripType == TIFFTYPE_LONG) ? 4 : 2;

    if( offsetsExternal )
    {
        // pad to even
        if( tif.size() & 1 )
            tif.push_back(0);
        stripOffsetsArrPos = tif.size();
        for( uint32_t i = 0; i < nStripTagCount; i++ )
        {
            uint32_t off = static_cast<uint32_t>(pixelDataOffset);
            if( nStripType == TIFFTYPE_LONG )
                put32(tif, off);
            else
                put16(tif, static_cast<uint16_t>(off & 0xffff));
        }
    }
    else
    {
        stripOffsetsInline = static_cast<uint32_t>(pixelDataOffset);
    }

    if( bcExternal )
    {
        if( tif.size() & 1 )
            tif.push_back(0);
        stripByteCountsArrPos = tif.size();
        for( uint32_t i = 0; i < nStripTagCount; i++ )
        {
            uint32_t bc = 16;
            if( nStripType == TIFFTYPE_LONG )
                put32(tif, bc);
            else
                put16(tif, static_cast<uint16_t>(bc & 0xffff));
        }
    }
    else
    {
        stripByteCountsInline = 16;
    }

    (void)entrySize;

    // --- IFD ---
    if( tif.size() & 1 )
        tif.push_back(0);
    size_t ifdPos = tif.size();

    // Number of directory entries.
    const uint16_t nEntries = 11;
    put16(tif, nEntries);

    writeEntry(tif, TAG_IMAGEWIDTH,      TIFFTYPE_LONG,  1, nWidth);
    writeEntry(tif, TAG_IMAGELENGTH,     TIFFTYPE_LONG,  1, nHeight);
    writeEntry(tif, TAG_BITSPERSAMPLE,   TIFFTYPE_SHORT, 1, nBitsPerSample);
    writeEntry(tif, TAG_COMPRESSION,     TIFFTYPE_SHORT, 1, 1 /*none*/);
    writeEntry(tif, TAG_PHOTOMETRIC,     TIFFTYPE_SHORT, 1, nPhotometric);
    writeEntry(tif, TAG_STRIPOFFSETS,    nStripType,     nStripTagCount,
               offsetsExternal ? static_cast<uint32_t>(stripOffsetsArrPos)
                               : stripOffsetsInline);
    writeEntry(tif, TAG_SAMPLESPERPIXEL, TIFFTYPE_SHORT, 1, nSamplesPerPixel);
    writeEntry(tif, TAG_ROWSPERSTRIP,    TIFFTYPE_LONG,  1, nRowsPerStrip);
    writeEntry(tif, TAG_STRIPBYTECOUNTS, nStripType,     nStripTagCount,
               bcExternal ? static_cast<uint32_t>(stripByteCountsArrPos)
                          : stripByteCountsInline);
    writeEntry(tif, TAG_PLANARCONFIG,    TIFFTYPE_SHORT, 1, 1 /*contig*/);
    writeEntry(tif, TAG_SAMPLEFORMAT,    TIFFTYPE_SHORT, 1, 1 /*uint*/);

    // Next IFD offset = 0.
    put32(tif, 0);

    // Fix up first-IFD offset in header.
    {
        uint32_t off = static_cast<uint32_t>(ifdPos);
        tif[ifdOffsetPos + 0] = static_cast<uint8_t>(off & 0xff);
        tif[ifdOffsetPos + 1] = static_cast<uint8_t>((off >> 8) & 0xff);
        tif[ifdOffsetPos + 2] = static_cast<uint8_t>((off >> 16) & 0xff);
        tif[ifdOffsetPos + 3] = static_cast<uint8_t>((off >> 24) & 0xff);
    }

    // Write to an in-memory VSI file.
    const char* pszFilename = "/vsimem/h2_oddbits.tif";
    VSILFILE* fp = VSIFileFromMemBuffer(
        pszFilename, reinterpret_cast<GByte*>(tif.data()),
        static_cast<vsi_l_offset>(tif.size()), FALSE );
    if( fp == NULL )
        return 0;
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hDS = GDALOpen( pszFilename, GA_ReadOnly );
    if( hDS != NULL )
    {
        int nBands = GDALGetRasterCount(hDS);
        for( int iBand = 1; iBand <= nBands && iBand <= 4; iBand++ )
        {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, iBand);
            if( hBand == NULL )
                continue;

            int nBXSize = 0, nBYSize = 0;
            GDALGetBlockSize(hBand, &nBXSize, &nBYSize);
            if( nBXSize <= 0 || nBYSize <= 0 )
                continue;

            int nXSize = GDALGetRasterBandXSize(hBand);
            int nYSize = GDALGetRasterBandYSize(hBand);

            std::vector<uint8_t> buf(
                static_cast<size_t>(nBXSize) * nBYSize *
                GDALGetDataTypeSizeBytes(GDALGetRasterDataType(hBand)) + 16);

            int nBlocksX = (nXSize + nBXSize - 1) / nBXSize;
            int nBlocksY = (nYSize + nBYSize - 1) / nBYSize;

            // Reading blocks routes through GTiffOddBitsBand::IReadBlock for
            // odd BitsPerSample, which calls IsBlockAvailable(nBlockId).
            for( int by = 0; by < nBlocksY; by++ )
            {
                for( int bx = 0; bx < nBlocksX; bx++ )
                {
                    GDALReadBlock(hBand, bx, by, buf.data());
                }
            }
        }

        GDALClose(hDS);
    }

    CPLPopErrorHandler();

    VSIUnlink(pszFilename);

    return 0;
}