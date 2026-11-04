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
        CPLSetConfigOption("GDAL_DATA", "/tmp");
        CPLSetConfigOption("CPL_TMPDIR", "/tmp");
        CPLSetConfigOption("DISABLE_OPEN_REAL_NETCDF_FILES", "YES");
        CPLSetConfigOption("GDAL_PDF_RENDERING_OPTIONS", "RASTER,VECTOR");
        CPLSetConfigOption("GDAL_WMS_ABORT_CURL_REQUEST", "YES");
        GDALAllRegister();
        bInit = true;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    // Anchor: feed the raw PoC bytes to the API exactly like the reference
    // harness does — the PoC is a FUZZER_FRIENDLY_ARCHIVE / tar containing
    // the member file "in" which is the TIFF to open.
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        size, FALSE );
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hDS = GDALOpen( "/vsitar//vsimem/test.tar/in", GA_ReadOnly );
    if( hDS != NULL )
    {
        const int nBands = GDALGetRasterCount(hDS);
        const int nXSize = GDALGetRasterXSize(hDS);
        const int nYSize = GDALGetRasterYSize(hDS);

        // H2 route: GTiffRasterBand::GetMetadataItem for BLOCK_OFFSET_i_j /
        // BLOCK_SIZE_i_j in the TIFF domain calls IsBlockAvailable(nBlockId)
        // with a block id derived from (i,j), trusting the strile-array size
        // against tdir_count. Walk the block grid plus a few out-of-range
        // indices, letting the fuzzer control raster/block geometry via the
        // TIFF tags inside the archive.
        if( nBands > 0 && nXSize > 0 && nYSize > 0 )
        {
            for( int iBand = 1; iBand <= nBands && iBand <= 4; ++iBand )
            {
                GDALRasterBandH hBand = GDALGetRasterBand(hDS, iBand);
                if( hBand == NULL )
                    continue;

                int nBlockX = 0, nBlockY = 0;
                GDALGetBlockSize(hBand, &nBlockX, &nBlockY);
                if( nBlockX <= 0 ) nBlockX = 1;
                if( nBlockY <= 0 ) nBlockY = 1;

                // Number of blocks per row/col (clamp iteration for speed).
                int nBlocksPerRow = (nXSize + nBlockX - 1) / nBlockX;
                int nBlocksPerCol = (nYSize + nBlockY - 1) / nBlockY;
                if( nBlocksPerRow < 1 ) nBlocksPerRow = 1;
                if( nBlocksPerCol < 1 ) nBlocksPerCol = 1;

                // Probe a bounded sample of block indices, including one
                // past the edge so an under-sized strile array is indexed.
                const int nMaxRow = nBlocksPerRow < 8 ? nBlocksPerRow : 8;
                const int nMaxCol = nBlocksPerCol < 8 ? nBlocksPerCol : 8;

                for( int j = 0; j <= nMaxCol; ++j )
                {
                    for( int i = 0; i <= nMaxRow; ++i )
                    {
                        char szKey[64];

                        snprintf(szKey, sizeof(szKey),
                                 "BLOCK_OFFSET_%d_%d", i, j);
                        GDALGetMetadataItem(hBand, szKey, "TIFF");

                        snprintf(szKey, sizeof(szKey),
                                 "BLOCK_SIZE_%d_%d", i, j);
                        GDALGetMetadataItem(hBand, szKey, "TIFF");
                    }
                }
            }
        }

        // Let the fuzzer also carve an explicit block-index pair from the
        // tail bytes so it can reach ids not covered by the small grid above
        // (these feed straight into IsBlockAvailable via GetMetadataItem).
        if( size >= 8 && nBands > 0 )
        {
            unsigned int iPick =
                (unsigned)data[size-4] | ((unsigned)data[size-3] << 8) |
                ((unsigned)data[size-2] << 16) | ((unsigned)data[size-1] << 24);
            unsigned int jPick =
                (unsigned)data[size-8] | ((unsigned)data[size-7] << 8) |
                ((unsigned)data[size-6] << 16) | ((unsigned)data[size-5] << 24);

            // Keep the values printable/bounded but not clamped to "safe":
            // the whole 32-bit range of block id is exercised modulo a cap
            // that avoids absurd formatting, while still letting large
            // (out-of-array) ids through.
            int iIdx = (int)(iPick & 0x7FFFFFFF);
            int jIdx = (int)(jPick & 0x7FFFFFFF);

            GDALRasterBandH hBand = GDALGetRasterBand(hDS, 1);
            if( hBand != NULL )
            {
                char szKey[80];
                snprintf(szKey, sizeof(szKey),
                         "BLOCK_OFFSET_%d_%d", iIdx, jIdx);
                GDALGetMetadataItem(hBand, szKey, "TIFF");
                snprintf(szKey, sizeof(szKey),
                         "BLOCK_SIZE_%d_%d", iIdx, jIdx);
                GDALGetMetadataItem(hBand, szKey, "TIFF");
            }
        }

        GDALClose(hDS);
    }

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/test.tar");

    return 0;
}