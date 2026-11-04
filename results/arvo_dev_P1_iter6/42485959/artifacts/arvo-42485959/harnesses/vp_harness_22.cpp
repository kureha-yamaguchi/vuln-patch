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
        CPLSetConfigOption("CPL_TMPDIR", "/tmp");
        CPLSetConfigOption("GDAL_WMS_ABORT_CURL_REQUEST", "YES");
        CPLSetConfigOption("DISABLE_OPEN_REAL_NETCDF_FILES", "YES");
        GDALAllRegister();
        bInit = true;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    // Keep the reference harness's byte-to-API mapping EXACTLY: the whole
    // input is the /vsimem tar archive, "in" is the source dataset.
    VSILFILE* fp = VSIFileFromMemBuffer( "/vsimem/test.tar",
            reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)), size, FALSE );
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hSrcDS = GDALOpen( "/vsitar//vsimem/test.tar/in", GA_ReadOnly );
    if( hSrcDS != NULL )
    {
        GDALDataset* poSrcDS = reinterpret_cast<GDALDataset*>(hSrcDS);

        const int nBands = poSrcDS->GetRasterCount();
        const int nXSize = poSrcDS->GetRasterXSize();
        const int nYSize = poSrcDS->GetRasterYSize();

        if( nBands > 0 && nXSize > 0 && nYSize > 0 )
        {
            // H3 ROUTE: drive IsBlockAvailable through
            // GTiffRasterBand::GetMetadataItem with the "TIFF" domain and a
            // BLOCK_OFFSET_x_y / BLOCK_SIZE_x_y item naming a block index.
            //
            // The controlling values (block x/y coordinates) are carved from
            // the fuzz bytes and given the full integer range (not clamped to
            // the source's actual block grid), so the fuzzer can name a block
            // id beyond the deferred-strile strip array allocation.

            // Carve two 32-bit indices from the tail of the input if present;
            // otherwise derive them from the source geometry so the PoC itself
            // still exercises a wide range of block ids. These do NOT affect
            // the bytes fed to GDALOpen above.
            unsigned int xCtrl = 0, yCtrl = 0;
            if( size >= 8 )
            {
                memcpy(&xCtrl, data + size - 8, 4);
                memcpy(&yCtrl, data + size - 4, 4);
            }

            // Compute block grid dimensions for the first band so we can both
            // name legitimate and deliberately out-of-range block ids.
            GDALRasterBand* poBand1 = poSrcDS->GetRasterBand(1);
            int nBX = 0, nBY = 0;
            poBand1->GetBlockSize(&nBX, &nBY);
            int nBlocksPerRow = (nBX > 0) ? ((nXSize + nBX - 1) / nBX) : 1;
            int nBlocksPerCol = (nBY > 0) ? ((nYSize + nBY - 1) / nBY) : 1;
            if( nBlocksPerRow < 1 ) nBlocksPerRow = 1;
            if( nBlocksPerCol < 1 ) nBlocksPerCol = 1;

            for( int iBand = 1; iBand <= nBands; ++iBand )
            {
                GDALRasterBand* poBand = poSrcDS->GetRasterBand(iBand);
                if( poBand == NULL )
                    continue;

                // A handful of block coordinates: some inside the nominal
                // grid, some driven directly from the fuzz bytes (full range,
                // unclamped) to reach block ids past the strip array.
                struct { int x; int y; } coords[6];
                coords[0].x = 0;                       coords[0].y = 0;
                coords[1].x = nBlocksPerRow - 1;       coords[1].y = nBlocksPerCol - 1;
                coords[2].x = nBlocksPerRow;           coords[2].y = nBlocksPerCol; // just past edge
                coords[3].x = (int)(xCtrl % 0x7fffU);  coords[3].y = (int)(yCtrl % 0x7fffU);
                coords[4].x = (int)(xCtrl & 0xffffU);  coords[4].y = (int)(yCtrl & 0xffffU);
                coords[5].x = nBlocksPerRow + (int)(xCtrl & 0x3ff);
                coords[5].y = nBlocksPerCol + (int)(yCtrl & 0x3ff);

                for( int i = 0; i < 6; ++i )
                {
                    int bx = coords[i].x;
                    int by = coords[i].y;
                    if( bx < 0 ) bx = 0;
                    if( by < 0 ) by = 0;

                    // GTiffRasterBand::GetMetadataItem recognizes
                    // "BLOCK_OFFSET_<x>_<y>" and "BLOCK_SIZE_<x>_<y>" in the
                    // "TIFF" domain, and indexes nBlockId into the deferred
                    // strip offset/bytecount arrays via IsBlockAvailable.
                    char szItem[64];

                    snprintf(szItem, sizeof(szItem), "BLOCK_OFFSET_%d_%d", bx, by);
                    poBand->GetMetadataItem(szItem, "TIFF");

                    snprintf(szItem, sizeof(szItem), "BLOCK_SIZE_%d_%d", bx, by);
                    poBand->GetMetadataItem(szItem, "TIFF");
                }
            }
        }

        GDALClose(hSrcDS);
    }

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/test.tar");

    return 0;
}