#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_string.h"
#include "cpl_vsi.h"
#include "gdal_priv.h"
#include "gdal_utils.h"
#include "gdal_frmts.h"

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    // Keep the reference harness' byte-to-API mapping EXACTLY:
    // the raw fuzz bytes ARE the /vsimem/test.tar FUZZER_FRIENDLY_ARCHIVE.
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        size, FALSE );
    if( fp )
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Open the embedded "in" entry exactly like the reference harness.
    GDALDatasetH hSrcDS = GDALOpen( "/vsitar//vsimem/test.tar/in", GA_ReadOnly );
    if( hSrcDS != NULL )
    {
        const int nBands = GDALGetRasterCount(hSrcDS);
        const int nRasterXSize = GDALGetRasterXSize(hSrcDS);
        const int nRasterYSize = GDALGetRasterYSize(hSrcDS);

        // H2 route: query band metadata items in the "TIFF" domain.
        // GTiffRasterBand::GetMetadataItem() parses keys of the form
        // BLOCK_OFFSET_<x>_<y> / BLOCK_SIZE_<x>_<y>, derives an nBlockId and
        // calls IsBlockAvailable(nBlockId, ...) -- the same tdir_count-trusting
        // index path as the PoC's coverage scan, but through a different public
        // entry point (GDALGetMetadataItem) and a different caller frame.
        for( int iBand = 1; iBand <= nBands && iBand <= 4; ++iBand )
        {
            GDALRasterBandH hBand = GDALGetRasterBand(hSrcDS, iBand);
            if( hBand == NULL )
                continue;

            int nBlockXSize = 0, nBlockYSize = 0;
            GDALGetBlockSize(hBand, &nBlockXSize, &nBlockYSize);

            // Derive the block grid dimensions the band would use.
            int nBlocksPerRow = 1;
            int nBlocksPerCol = 1;
            if( nBlockXSize > 0 )
                nBlocksPerRow = (nRasterXSize + nBlockXSize - 1) / nBlockXSize;
            if( nBlockYSize > 0 )
                nBlocksPerCol = (nRasterYSize + nBlockYSize - 1) / nBlockYSize;
            if( nBlocksPerRow < 1 ) nBlocksPerRow = 1;
            if( nBlocksPerCol < 1 ) nBlocksPerCol = 1;

            // Carve an extra, fuzzer-controlled block index out of the tail of
            // the input so libFuzzer can push the x/y well past the declared
            // strile array length (the controlling value of the root cause).
            // Do NOT clamp to a safe range.
            int nExtraX = 0, nExtraY = 0;
            if( size >= 4 )
            {
                nExtraX = (int)( data[size - 1] |
                                 ((int)data[size - 2] << 8) );
                nExtraY = (int)( data[size - 3] |
                                 ((int)data[size - 4] << 8) );
            }

            // Walk the "legal" grid, then probe the fuzzer-chosen extremes.
            const int kMaxX = nBlocksPerRow < 64 ? nBlocksPerRow : 64;
            const int kMaxY = nBlocksPerCol < 64 ? nBlocksPerCol : 64;

            for( int iY = 0; iY <= kMaxY; ++iY )
            {
                for( int iX = 0; iX <= kMaxX; ++iX )
                {
                    char szKey[64];

                    snprintf(szKey, sizeof(szKey),
                             "BLOCK_OFFSET_%d_%d", iX, iY);
                    GDALGetMetadataItem(hBand, szKey, "TIFF");

                    snprintf(szKey, sizeof(szKey),
                             "BLOCK_SIZE_%d_%d", iX, iY);
                    GDALGetMetadataItem(hBand, szKey, "TIFF");
                }
            }

            // Fuzzer-controlled out-of-grid probes: these drive nBlockId
            // (derived from x + y*nBlocksPerRow) up toward and beyond the
            // truncated td_stripoffset/td_stripbytecount array length, which
            // is exactly the assumption IsBlockAvailable violates.
            {
                char szKey[64];

                snprintf(szKey, sizeof(szKey),
                         "BLOCK_OFFSET_%d_%d", nExtraX, nExtraY);
                GDALGetMetadataItem(hBand, szKey, "TIFF");

                snprintf(szKey, sizeof(szKey),
                         "BLOCK_SIZE_%d_%d", nExtraX, nExtraY);
                GDALGetMetadataItem(hBand, szKey, "TIFF");

                // Also probe the last legal row/col ids and the ones just past
                // them, since tdir_count may be smaller than nBlocksPerBand.
                for( int d = -1; d <= 2; ++d )
                {
                    int bx = nBlocksPerRow - 1 + d;
                    int by = nBlocksPerCol - 1 + d;
                    if( bx < 0 ) bx = 0;
                    if( by < 0 ) by = 0;

                    snprintf(szKey, sizeof(szKey),
                             "BLOCK_OFFSET_%d_%d", bx, by);
                    GDALGetMetadataItem(hBand, szKey, "TIFF");

                    snprintf(szKey, sizeof(szKey),
                             "BLOCK_SIZE_%d_%d", bx, by);
                    GDALGetMetadataItem(hBand, szKey, "TIFF");
                }
            }
        }

        GDALClose(hSrcDS);
    }

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/test.tar");

    return 0;
}