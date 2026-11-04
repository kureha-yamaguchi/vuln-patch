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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

static void EnsureInit()
{
    static bool bInit = false;
    if( !bInit )
    {
        CPLSetConfigOption("CPL_TMPDIR", "/tmp");
        CPLSetConfigOption("GDAL_WMS_ABORT_CURL_REQUEST", "YES");
        // Make sure the deferred-strile load optimization code path is active.
        CPLSetConfigOption("GTIFF_DIRECT_IO", "NO");
        CPLSetConfigOption("GTIFF_VIRTUAL_MEM_IO", "NO");
        GDALAllRegister();
        bInit = true;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    if( size == 0 )
        return 0;

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Feed the PoC bytes to the API exactly as the reference harness does:
    // wrap the whole buffer as a /vsimem tar archive and open the "in" member.
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        static_cast<vsi_l_offset>(size), FALSE );
    VSIFCloseL(fp);

    GDALDatasetH hSrcDS = GDALOpen( "/vsitar//vsimem/test.tar/in", GA_ReadOnly );
    if( hSrcDS != NULL )
    {
        GDALDataset* poDS = reinterpret_cast<GDALDataset*>(hSrcDS);
        const int nBands = poDS->GetRasterCount();
        const int nXSize = poDS->GetRasterXSize();
        const int nYSize = poDS->GetRasterYSize();

        if( nBands > 0 && nXSize > 0 && nYSize > 0 )
        {
            // H3 route: GTiffRasterBand::GetMetadataItem("BLOCK_OFFSET_x_y","TIFF")
            // and BLOCK_SIZE_x_y both index nBlockId into the (possibly
            // undersized) deferred strip arrays through IsBlockAvailable,
            // with no independent bound check.
            //
            // The fuzzer controls the block indices queried; we carve a seed
            // index from the fuzz bytes AND also sweep a small range so the
            // undersized-array index is reached even if the carved index misses.

            // Carve a controlling x/y from the tail of the input (do not clamp
            // to safe values -- hand the fuzzer the whole range).
            unsigned int carvedX = 0, carvedY = 0;
            if( size >= 4 )
            {
                carvedX = (static_cast<unsigned int>(data[size - 1]) << 8) |
                           static_cast<unsigned int>(data[size - 2]);
                carvedY = (static_cast<unsigned int>(data[size - 3]) << 8) |
                           static_cast<unsigned int>(data[size - 4]);
            }

            // Limit the number of bands we iterate to keep per-input work small.
            const int nBandsToProbe = (nBands < 4) ? nBands : 4;

            for( int iBand = 1; iBand <= nBandsToProbe; ++iBand )
            {
                GDALRasterBand* poBand = poDS->GetRasterBand(iBand);
                if( poBand == NULL )
                    continue;

                const int nBXSize = poBand->GetXSize();
                const int nBYSize = poBand->GetYSize();
                int nBlockXSize = 0, nBlockYSize = 0;
                poBand->GetBlockSize(&nBlockXSize, &nBlockYSize);
                if( nBlockXSize <= 0 || nBlockYSize <= 0 ||
                    nBXSize <= 0 || nBYSize <= 0 )
                    continue;

                const int nBlocksPerRow = (nBXSize + nBlockXSize - 1) / nBlockXSize;
                const int nBlocksPerCol = (nBYSize + nBlockYSize - 1) / nBlockYSize;

                // Candidate block coordinates: the fuzzer-carved pair, plus a
                // sweep that walks past the legitimate block grid so that
                // nBlockId exceeds td_nstrips / the reallocated array size.
                int candX[6];
                int candY[6];
                int nCand = 0;

                candX[nCand] = static_cast<int>(carvedX % (nBlocksPerRow + 2));
                candY[nCand] = static_cast<int>(carvedY % (nBlocksPerCol + 2));
                nCand++;

                // Exactly at and one past the valid grid edges.
                candX[nCand] = nBlocksPerRow - 1; candY[nCand] = nBlocksPerCol - 1; nCand++;
                candX[nCand] = nBlocksPerRow;     candY[nCand] = nBlocksPerCol;     nCand++;
                candX[nCand] = 0;                 candY[nCand] = nBlocksPerCol - 1; nCand++;
                candX[nCand] = nBlocksPerRow - 1; candY[nCand] = 0;                 nCand++;
                // A far index derived from the carved value (bounded so the
                // string formatting stays sane but still allows huge nBlockId).
                candX[nCand] = static_cast<int>(carvedX & 0x7FFF);
                candY[nCand] = static_cast<int>(carvedY & 0x7FFF);
                nCand++;

                for( int c = 0; c < nCand; ++c )
                {
                    int bx = candX[c];
                    int by = candY[c];
                    if( bx < 0 || by < 0 )
                        continue;

                    char szName[64];

                    // BLOCK_OFFSET_x_y : routes into IsBlockAvailable(nBlockId)
                    snprintf(szName, sizeof(szName), "BLOCK_OFFSET_%d_%d", bx, by);
                    poBand->GetMetadataItem(szName, "TIFF");

                    // BLOCK_SIZE_x_y : parallel query, same indexing path
                    snprintf(szName, sizeof(szName), "BLOCK_SIZE_%d_%d", bx, by);
                    poBand->GetMetadataItem(szName, "TIFF");
                }
            }
        }

        GDALClose(hSrcDS);
    }

    VSIUnlink("/vsimem/test.tar");

    CPLPopErrorHandler();
    return 0;
}