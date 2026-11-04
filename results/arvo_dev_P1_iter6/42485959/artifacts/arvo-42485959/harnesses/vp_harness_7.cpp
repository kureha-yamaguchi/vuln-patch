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

static void EnsureInit()
{
    static bool bInit = false;
    if( !bInit )
    {
        CPLSetConfigOption("GDAL_DATA", "/tmp");
        CPLSetConfigOption("CPL_TMPDIR", "/tmp");
        CPLSetConfigOption("GDAL_WMS_ABORT_CURL_REQUEST", "YES");
        GDALAllRegister();
        bInit = true;
    }
}

// --- little-endian TIFF writer helpers -------------------------------------
static void put16(std::vector<uint8_t>& b, uint16_t v)
{
    b.push_back(v & 0xff);
    b.push_back((v >> 8) & 0xff);
}
static void put32(std::vector<uint8_t>& b, uint32_t v)
{
    b.push_back(v & 0xff);
    b.push_back((v >> 8) & 0xff);
    b.push_back((v >> 16) & 0xff);
    b.push_back((v >> 24) & 0xff);
}

// Build an NBITS (odd-bits) TIFF whose StripOffsets/StripByteCount tag counts,
// ImageLength and RowsPerStrip are carved from the fuzz bytes, so that the
// number of strips td_nstrips implied by the geometry can disagree with the
// actual tag element counts -- the exact mismatch that lets IsBlockAvailable
// index past the heap array sized from the tag count.
static std::vector<uint8_t> BuildOddBitsTiff(const uint8_t* data, size_t size)
{
    // Carve controlling fields.
    auto rd16 = [&](size_t off, uint16_t def) -> uint16_t {
        if( off + 1 < size )
            return (uint16_t)(data[off] | (data[off+1] << 8));
        return def;
    };
    auto rd32 = [&](size_t off, uint32_t def) -> uint32_t {
        if( off + 3 < size )
            return (uint32_t)(data[off] | (data[off+1] << 8) |
                              (data[off+2] << 16) | (data[off+3] << 24));
        return def;
    };

    uint32_t nImageWidth  = (rd16(0, 8) % 64) + 1;      // modest width
    uint32_t nImageLength = (rd16(2, 16) % 4096) + 1;   // controls td_nstrips
    uint16_t nRowsPerStrip = (uint16_t)((rd16(4, 1) % 64) + 1);

    // NBITS < 8 : pick 1/2/4 bits so the GTiffOddBitsBand path is taken.
    static const uint16_t kNBits[] = {1, 2, 4};
    uint16_t nBitsPerSample = kNBits[ (size > 6 ? data[6] : 0) % 3 ];

    // The number of StripOffset / StripByteCount entries written is carved
    // DIRECTLY from the fuzz bytes and NOT clamped to the strip count, so the
    // tag count can be smaller (or larger) than td_nstrips.
    uint32_t nStripsGeom =
        (nImageLength + nRowsPerStrip - 1) / nRowsPerStrip;
    uint32_t nTagCount = rd32(8, 1);
    if( nTagCount == 0 ) nTagCount = 1;
    nTagCount %= 8192;            // keep file small / fast
    if( nTagCount == 0 ) nTagCount = 1;

    // The strip array element type is carved too (SHORT vs LONG vs LONG8),
    // since IsBlockAvailable's deferred-strile branch keys on tdir_type.
    static const uint16_t kTypes[]  = {3 /*SHORT*/, 4 /*LONG*/, 16 /*LONG8*/};
    static const uint32_t kTypeSz[] = {2, 4, 8};
    unsigned nTypeIdx = (size > 7 ? data[7] : 0) % 3;
    uint16_t nStripType = kTypes[nTypeIdx];
    uint32_t nStripElemSz = kTypeSz[nTypeIdx];

    std::vector<uint8_t> t;
    // Classic little-endian TIFF header.
    t.push_back('I'); t.push_back('I');
    put16(t, 42);

    // Layout: header(8) | [strip offset array][strip bytecount array] | IFD
    const uint32_t nHeaderSz = 8;
    const uint32_t nOffArrSz = nTagCount * nStripElemSz;
    const uint32_t nCntArrSz = nTagCount * nStripElemSz;
    const uint32_t nStripOffArrPos = nHeaderSz;
    const uint32_t nStripCntArrPos = nStripOffArrPos + nOffArrSz;
    const uint32_t nIFDPos = nStripCntArrPos + nCntArrSz;

    put32(t, nIFDPos);  // offset to first IFD

    // --- strip offset array ---
    for( uint32_t i = 0; i < nTagCount; ++i )
    {
        // point all strips somewhere inside the file (plausible but tiny)
        uint64_t v = nHeaderSz + ((uint64_t)i % 7);
        for( uint32_t k = 0; k < nStripElemSz; ++k )
            t.push_back((uint8_t)((v >> (8*k)) & 0xff));
    }
    // --- strip bytecount array ---
    for( uint32_t i = 0; i < nTagCount; ++i )
    {
        uint64_t v = 1;
        for( uint32_t k = 0; k < nStripElemSz; ++k )
            t.push_back((uint8_t)((v >> (8*k)) & 0xff));
    }

    // --- IFD ---
    // Entries (sorted by tag):
    //   256 ImageWidth      (LONG)
    //   257 ImageLength     (LONG)
    //   258 BitsPerSample   (SHORT)   <-- NBITS < 8
    //   259 Compression     (SHORT)   = 1 (none)
    //   262 Photometric     (SHORT)   = 1 (minisblack)
    //   273 StripOffsets    (type)    count=nTagCount
    //   277 SamplesPerPixel (SHORT)   = 1
    //   278 RowsPerStrip    (SHORT)
    //   279 StripByteCounts (type)    count=nTagCount
    //   339 SampleFormat    (SHORT)   = 1 (unsigned int)
    const uint16_t nEntries = 10;
    put16(t, nEntries);

    auto emitEntry = [&](uint16_t tag, uint16_t type, uint32_t count,
                         uint32_t valueOrOffset)
    {
        put16(t, tag);
        put16(t, type);
        put32(t, count);
        put32(t, valueOrOffset);
    };

    // For inline SHORT values the value goes in the low 16 bits (LE).
    emitEntry(256, 4 /*LONG*/, 1, nImageWidth);
    emitEntry(257, 4 /*LONG*/, 1, nImageLength);
    emitEntry(258, 3 /*SHORT*/, 1, nBitsPerSample);
    emitEntry(259, 3 /*SHORT*/, 1, 1);            // Compression = none
    emitEntry(262, 3 /*SHORT*/, 1, 1);            // Photometric minisblack
    emitEntry(273, nStripType, nTagCount, nStripOffArrPos);   // StripOffsets
    emitEntry(277, 3 /*SHORT*/, 1, 1);            // SamplesPerPixel
    emitEntry(278, 3 /*SHORT*/, 1, nRowsPerStrip);
    emitEntry(279, nStripType, nTagCount, nStripCntArrPos);   // StripByteCounts
    emitEntry(339, 3 /*SHORT*/, 1, 1);            // SampleFormat = uint

    put32(t, 0);  // next IFD = none

    return t;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // --- Route A: synthesised NBITS TIFF, driven through the odd-bits band ---
    // This is the NEW route: build the odd-bits container ourselves and open it
    // directly, then exercise ReadBlock -> GTiffOddBitsBand::IReadBlock ->
    // IsBlockAvailable, with StripOffset/StripByteCount tag counts carved from
    // the fuzz bytes so td_nstrips can disagree with the array allocation.
    {
        std::vector<uint8_t> tiff = BuildOddBitsTiff(data, size);
        const char* pszName = "/vsimem/oddbits.tif";
        VSILFILE* fp = VSIFileFromMemBuffer(
            pszName,
            reinterpret_cast<GByte*>(tiff.data()),
            static_cast<vsi_l_offset>(tiff.size()),
            FALSE);
        if( fp )
            VSIFCloseL(fp);

        GDALDatasetH hDS = GDALOpen(pszName, GA_ReadOnly);
        if( hDS != NULL )
        {
            GDALDataset* poDS = reinterpret_cast<GDALDataset*>(hDS);
            const int nBands = poDS->GetRasterCount();
            for( int iBand = 1; iBand <= nBands; ++iBand )
            {
                GDALRasterBand* poBand = poDS->GetRasterBand(iBand);
                if( poBand == NULL )
                    continue;

                int nBXSize = 0, nBYSize = 0;
                poBand->GetBlockSize(&nBXSize, &nBYSize);
                if( nBXSize <= 0 || nBYSize <= 0 )
                    continue;

                const int nXBlocks =
                    (poBand->GetXSize() + nBXSize - 1) / nBXSize;
                const int nYBlocks =
                    (poBand->GetYSize() + nBYSize - 1) / nBYSize;

                // Walk every block id so nBlockId ranges across the (possibly
                // undersized) strip arrays -- this is where IsBlockAvailable
                // gets indexed on the odd-bits read path.
                for( int iY = 0; iY < nYBlocks; ++iY )
                {
                    for( int iX = 0; iX < nXBlocks; ++iX )
                    {
                        GDALRasterBlock* poBlock =
                            poBand->GetLockedBlockRef(iX, iY, TRUE);
                        if( poBlock )
                            poBlock->DropLock();
                    }
                }

                // Also exercise the data-coverage path into IGetDataCoverageStatus
                // -> IsBlockAvailable (the PoC's immediate caller, via a
                // different public entry than CreateCopy).
                double dfPct = 0.0;
                poBand->GetDataCoverageStatus(
                    0, 0, poBand->GetXSize(), poBand->GetYSize(),
                    0, &dfPct);
            }
            GDALClose(hDS);
        }
        VSIUnlink(pszName);
    }

    // --- Route B: keep the reference harness's bytes-to-API mapping so the
    // recorded PoC still seeds this target. The PoC is a FUZZER_FRIENDLY_ARCHIVE
    // tar; drive it through GDALTranslate exactly as the original fuzzer does,
    // which also reaches CreateCopy -> CopyWholeRaster -> IsBlockAvailable. ---
    {
        const char* pszTar = "/vsimem/test.tar";
        VSILFILE* fp = VSIFileFromMemBuffer(
            pszTar,
            reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
            static_cast<vsi_l_offset>(size),
            FALSE);
        if( fp )
            VSIFCloseL(fp);

        char** papszArgv = NULL;
        papszArgv = CSLAddString(papszArgv, "-limit_outsize");
        papszArgv = CSLAddString(papszArgv, "1000000");

        VSILFILE* fpCmd = VSIFOpenL("/vsitar//vsimem/test.tar/cmd.txt", "rb");
        if( fpCmd != NULL )
        {
            const char* pszLine = NULL;
            while( (pszLine = CPLReadLineL(fpCmd)) != NULL )
            {
                if( !EQUAL(pszLine, "-limit_outsize") )
                    papszArgv = CSLAddString(papszArgv, pszLine);
            }
            VSIFCloseL(fpCmd);
        }

        if( papszArgv != NULL )
        {
            GDALTranslateOptions* psOptions =
                GDALTranslateOptionsNew(papszArgv, NULL);
            if( psOptions )
            {
                GDALDatasetH hSrcDS =
                    GDALOpen("/vsitar//vsimem/test.tar/in", GA_ReadOnly);
                if( hSrcDS != NULL )
                {
                    int bUsageError = FALSE;
                    GDALDatasetH hOutDS = GDALTranslate(
                        "/vsimem/out.tif", hSrcDS, psOptions, &bUsageError);
                    if( hOutDS != NULL )
                        GDALClose(hOutDS);
                    GDALClose(hSrcDS);
                    VSIUnlink("/vsimem/out.tif");
                }
                GDALTranslateOptionsFree(psOptions);
            }
            CSLDestroy(papszArgv);
        }

        VSIUnlink(pszTar);
    }

    CPLPopErrorHandler();
    return 0;
}