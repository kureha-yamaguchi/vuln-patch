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

// Route H2: reach GTiffDataset::IsBlockAvailable via
// GTiffRasterBand::GetMetadataItem (BLOCK_OFFSET_i_j / BLOCK_SIZE_i_j keys in
// the TIFF domain). The library initialisation and the bytes->TIFF mapping
// follow the reference harness: we build a classic TIFF with an oversized
// StripOffsets/StripByteCounts tdir_count so the strile arrays allocated by
// libtiff are shorter than the declared count. We then query per-block offset
// metadata, driving a block id up to the (over-declared) number of blocks into
// IsBlockAvailable's tdir_count-trusting index path.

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

// Little-endian classic TIFF writers.
static void putU16(std::string& s, uint16_t v)
{
    s.push_back((char)(v & 0xff));
    s.push_back((char)((v >> 8) & 0xff));
}
static void putU32(std::string& s, uint32_t v)
{
    s.push_back((char)(v & 0xff));
    s.push_back((char)((v >> 8) & 0xff));
    s.push_back((char)((v >> 16) & 0xff));
    s.push_back((char)((v >> 24) & 0xff));
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    // Carve controlling fields from the fuzz bytes. Give the fuzzer the whole
    // range of raster geometry and the declared strip count.
    // Layout of our carve prefix:
    //   [0..1]  image width  (u16)
    //   [2..3]  image height (u16)
    //   [4..5]  rows per strip (u16)
    //   [6..9]  declared tdir_count for StripOffsets/StripByteCounts (u32)
    //   [10]    block index i selector
    //   [11]    which metadata key family
    //   rest    unused payload (lets mutations vary everything else)
    if( size < 12 )
        return 0;

    uint32_t nWidth  = (uint32_t)(data[0] | (data[1] << 8));
    uint32_t nHeight = (uint32_t)(data[2] | (data[3] << 8));
    uint32_t nRowsPerStrip = (uint32_t)(data[4] | (data[5] << 8));
    uint32_t nDeclaredStrips =
        (uint32_t)(data[6] | (data[7] << 8) | (data[8] << 16) | (data[9] << 24));
    uint32_t nBlockSel = data[10];
    uint32_t nKeyFam = data[11];

    // Keep raster geometry in a sane but attacker-influenced range so GDALOpen
    // does not reject the file outright, while still letting the strip-count
    // mismatch dominate. Do NOT clamp nDeclaredStrips (that's the controlling
    // field we want the fuzzer to roam).
    if( nWidth == 0 ) nWidth = 1;
    if( nHeight == 0 ) nHeight = 1;
    if( nWidth > 4096 ) nWidth = 1 + (nWidth % 4096);
    if( nHeight > 4096 ) nHeight = 1 + (nHeight % 4096);
    if( nRowsPerStrip == 0 ) nRowsPerStrip = 1;
    if( nRowsPerStrip > nHeight ) nRowsPerStrip = nHeight;

    const uint32_t nActualStrips =
        (nHeight + nRowsPerStrip - 1) / nRowsPerStrip;

    // Build a classic (little-endian) TIFF.
    // Header: II 42 <offset to IFD>
    std::string tif;
    tif += "II";
    putU16(tif, 42);

    // We will lay out: header (8 bytes), then pixel data region, then the IFD.
    // To keep things simple, put the IFD at a fixed offset right after a small
    // pixel buffer, and place strip offset/bytecount arrays after the IFD.

    // Number of IFD entries.
    const uint16_t nEntries = 10;

    // Reserve a small pixel data blob.
    const uint32_t nPixelBytes = 64;
    const uint32_t nPixelOffset = 8; // right after header

    // IFD starts after the pixel blob.
    const uint32_t nIFDOffset = nPixelOffset + nPixelBytes;

    // Each IFD entry is 12 bytes; the IFD block is:
    //   2 bytes count + nEntries*12 + 4 bytes next-IFD offset.
    const uint32_t nIFDSize = 2 + nEntries * 12 + 4;

    // Strip arrays are placed after the IFD. We deliberately allocate storage
    // for only nActualStrips entries in the file, but we will declare
    // tdir_count = nDeclaredStrips (potentially much larger), so libtiff's
    // limited fetch truncates the arrays while GDAL trusts tdir_count.
    const uint32_t nArraysOffset = nIFDOffset + nIFDSize;

    // Bytes actually present for each strip array (LONG = 4 bytes each).
    // Keep the file from exploding: cap physical array storage.
    uint32_t nPhysStrips = nActualStrips;
    if( nPhysStrips > 4096 ) nPhysStrips = 4096;

    const uint32_t nStripOffsetsArrOff = nArraysOffset;
    const uint32_t nStripBytecountsArrOff =
        nStripOffsetsArrOff + nPhysStrips * 4;

    // Fill header..IFD region with the pixel blob.
    tif.resize(nPixelOffset, 0);
    tif.append(nPixelBytes, '\0');

    // Now emit the IFD.
    putU16(tif, nEntries);

    // Helper to emit a single LONG-valued IFD entry (count=1, inline value).
    auto putEntryLong1 = [&](uint16_t tag, uint32_t value)
    {
        putU16(tif, tag);
        putU16(tif, 4 /* TIFF_LONG */);
        putU32(tif, 1);
        putU32(tif, value);
    };
    auto putEntryShort1 = [&](uint16_t tag, uint16_t value)
    {
        putU16(tif, tag);
        putU16(tif, 3 /* TIFF_SHORT */);
        putU32(tif, 1);
        // inline value stored left-justified.
        putU16(tif, value);
        putU16(tif, 0);
    };
    auto putEntryLongArray = [&](uint16_t tag, uint32_t count, uint32_t off)
    {
        putU16(tif, tag);
        putU16(tif, 4 /* TIFF_LONG */);
        putU32(tif, count);
        putU32(tif, off);
    };

    // IFD entries must be in ascending tag order.
    // 256 ImageWidth
    putEntryLong1(256, nWidth);
    // 257 ImageLength
    putEntryLong1(257, nHeight);
    // 258 BitsPerSample
    putEntryShort1(258, 8);
    // 259 Compression = 1 (none)
    putEntryShort1(259, 1);
    // 262 PhotometricInterpretation = 1 (BlackIsZero)
    putEntryShort1(262, 1);
    // 273 StripOffsets -- DECLARED count oversized, array physically short.
    putEntryLongArray(273, nDeclaredStrips, nStripOffsetsArrOff);
    // 277 SamplesPerPixel = 1
    putEntryShort1(277, 1);
    // 278 RowsPerStrip
    putEntryLong1(278, nRowsPerStrip);
    // 279 StripByteCounts -- DECLARED count oversized, array physically short.
    putEntryLongArray(279, nDeclaredStrips, nStripBytecountsArrOff);
    // 339 SampleFormat = 1 (unsigned int)
    putEntryShort1(339, 1);

    // Next IFD offset = 0
    putU32(tif, 0);

    // Emit the physically-present strip offset array (nPhysStrips LONGs).
    for( uint32_t i = 0; i < nPhysStrips; ++i )
        putU32(tif, nPixelOffset);
    // Emit the physically-present strip bytecount array.
    for( uint32_t i = 0; i < nPhysStrips; ++i )
        putU32(tif, 1);

    // Materialise as an in-memory TAR archive matching the reference harness's
    // /vsitar//vsimem/test.tar/in layout? Simpler: write the TIFF directly to
    // /vsimem and open it as a GeoTIFF. The anchored call (IsBlockAvailable) is
    // reached through GetMetadataItem regardless of container.
    const char* pszTifPath = "/vsimem/h2_test.tif";
    VSILFILE* fpw = VSIFOpenL(pszTifPath, "wb");
    if( fpw == nullptr )
        return 0;
    VSIFWriteL(tif.data(), 1, tif.size(), fpw);
    VSIFCloseL(fpw);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Force deferred strile load path (the dialect the crash requires) and
    // read-only access.
    CPLSetConfigOption("GTIFF_DIRECT_IO", "NO");

    GDALDatasetH hDS = GDALOpen(pszTifPath, GA_ReadOnly);
    if( hDS != nullptr )
    {
        const int nBands = GDALGetRasterCount(hDS);
        if( nBands >= 1 )
        {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, 1);
            if( hBand != nullptr )
            {
                int nBXSize = 0, nBYSize = 0;
                GDALGetBlockSize(hBand, &nBXSize, &nBYSize);

                // Number of blocks per row/col (declared geometry).
                int nBandXSize = GDALGetRasterBandXSize(hBand);
                int nBandYSize = GDALGetRasterBandYSize(hBand);
                int nBlocksPerRow =
                    (nBXSize > 0) ? (nBandXSize + nBXSize - 1) / nBXSize : 1;
                int nBlocksPerCol =
                    (nBYSize > 0) ? (nBandYSize + nBYSize - 1) / nBYSize : 1;
                if( nBlocksPerRow < 1 ) nBlocksPerRow = 1;
                if( nBlocksPerCol < 1 ) nBlocksPerCol = 1;

                // Choose a block id guided by fuzz bytes but capped to the
                // declared block grid (that's what GetMetadataItem accepts).
                // The declared tdir_count is oversized, so even an in-range
                // block id can index past the truncated strile array.
                int iBlockX = (int)(nBlockSel % (uint32_t)nBlocksPerRow);
                int iBlockY = (int)((nBlockSel / (uint32_t)nBlocksPerRow)
                                    % (uint32_t)nBlocksPerCol);

                char szKey[64];

                // Drive the H2 route: query BLOCK_OFFSET / BLOCK_SIZE metadata
                // items in the TIFF domain, which call IsBlockAvailable.
                if( (nKeyFam & 1) == 0 )
                    snprintf(szKey, sizeof(szKey), "BLOCK_OFFSET_%d_%d",
                             iBlockX, iBlockY);
                else
                    snprintf(szKey, sizeof(szKey), "BLOCK_SIZE_%d_%d",
                             iBlockX, iBlockY);

                // Primary anchored call (new route into IsBlockAvailable).
                const char* pszVal =
                    GDALGetMetadataItem(hBand, szKey, "TIFF");
                (void)pszVal;

                // Explore a few more block ids across the whole declared grid
                // so mutations reach every corner of the index path, including
                // the last block (nBlocksPerRow*nBlocksPerCol - 1).
                int nTotalBlocks = nBlocksPerRow * nBlocksPerCol;
                int aiProbe[4];
                aiProbe[0] = 0;
                aiProbe[1] = (nTotalBlocks > 0) ? (nTotalBlocks - 1) : 0;
                aiProbe[2] = (int)(nBlockSel % (uint32_t)(nTotalBlocks > 0
                                                          ? nTotalBlocks : 1));
                aiProbe[3] = (nTotalBlocks > 1) ? (nTotalBlocks / 2) : 0;

                for( int p = 0; p < 4; ++p )
                {
                    int bid = aiProbe[p];
                    if( bid < 0 ) bid = 0;
                    int bx = bid % nBlocksPerRow;
                    int by = bid / nBlocksPerRow;
                    char szK2[64];
                    snprintf(szK2, sizeof(szK2), "BLOCK_OFFSET_%d_%d", bx, by);
                    const char* v2 = GDALGetMetadataItem(hBand, szK2, "TIFF");
                    (void)v2;
                    snprintf(szK2, sizeof(szK2), "BLOCK_SIZE_%d_%d", bx, by);
                    v2 = GDALGetMetadataItem(hBand, szK2, "TIFF");
                    (void)v2;
                }
            }
        }
        GDALClose(hDS);
    }

    CPLPopErrorHandler();

    VSIUnlink(pszTifPath);

    return 0;
}