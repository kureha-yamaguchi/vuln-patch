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

extern "C" int LLVMFuzzerInitialize(int* /*argc*/, char*** argv)
{
    const char* exe_path = (*argv)[0];
    CPLSetConfigOption("GDAL_DATA", CPLGetPath(exe_path));
    CPLSetConfigOption("CPL_TMPDIR", "/tmp");
    CPLSetConfigOption("DISABLE_OPEN_REAL_NETCDF_FILES", "YES");
    CPLSetConfigOption("GDAL_PDF_RENDERING_OPTIONS", "RASTER,VECTOR");
    CPLSetConfigOption("GDAL_WMS_ABORT_CURL_REQUEST", "YES");
    GDALAllRegister();
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // Keep the reference harness's byte-to-API mapping EXACTLY: the PoC is a
    // FUZZER_FRIENDLY_ARCHIVE with an "in" member read through /vsitar/.
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)), size, FALSE);
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Open the source TIFF exactly as the reference harness does. This is the
    // DEFER_STRILE_LOAD / GA_ReadOnly path that fills the deferred-strile
    // entries (td_stripoffset_entry / td_stripbytecount_entry) and the
    // possibly-undersized strip arrays.
    GDALDatasetH hSrcDS = GDALOpen("/vsitar//vsimem/test.tar/in", GA_ReadOnly);
    if( hSrcDS != NULL )
    {
        GDALDataset* poSrcDS = reinterpret_cast<GDALDataset*>(hSrcDS);

        const int nBands = poSrcDS->GetRasterCount();
        const int nXSize = poSrcDS->GetRasterXSize();
        const int nYSize = poSrcDS->GetRasterYSize();

        // H3 route: GTiffRasterBand::GetMetadataItem("BLOCK_OFFSET_x_y","TIFF")
        // and "BLOCK_SIZE_x_y" index nBlockId into the same deferred strip
        // arrays that IsBlockAvailable trusts to be large enough. Drive block
        // indices across the whole range, including well past any plausible
        // allocation, so the fuzzer can violate the td_nstrips / tdir_count /
        // nStripArrayAlloc consistency assumption on the metadata-query path
        // (a caller the CreateCopy fix did not harden).
        if( nBands >= 1 && nXSize > 0 && nYSize > 0 )
        {
            // Carve controlling block coordinates from the fuzz bytes. Give
            // libFuzzer the full range; do NOT clamp to "safe" indices.
            // Use trailing bytes of the archive so mutations of the PoC's
            // tail drive the queried block coordinate.
            int nBlockXSize = 0, nBlockYSize = 0;

            for( int iBand = 1; iBand <= nBands && iBand <= 4; ++iBand )
            {
                GDALRasterBand* poBand = poSrcDS->GetRasterBand(iBand);
                if( poBand == NULL )
                    continue;

                poBand->GetBlockSize(&nBlockXSize, &nBlockYSize);
                if( nBlockXSize <= 0 ) nBlockXSize = 1;
                if( nBlockYSize <= 0 ) nBlockYSize = 1;

                const int nBlocksPerRow =
                    (nXSize + nBlockXSize - 1) / nBlockXSize;
                const int nBlocksPerCol =
                    (nYSize + nBlockYSize - 1) / nBlockYSize;
                if( nBlocksPerRow <= 0 || nBlocksPerCol <= 0 )
                    continue;

                // Derive a few candidate block coordinates from fuzz bytes,
                // spanning from inside the grid to past its nominal extent so
                // the queried nBlockId can exceed the allocated strip array.
                unsigned seed = 0x9e3779b9u + (unsigned)iBand * 2654435761u;
                for( size_t i = 0; i < size; ++i )
                    seed = seed * 1000003u + data[i];

                for( int iTry = 0; iTry < 6; ++iTry )
                {
                    seed = seed * 1000003u + (unsigned)iTry;

                    // Mix carved offsets: some in-range, some just beyond.
                    int bx, by;
                    switch( iTry )
                    {
                        case 0: bx = 0; by = 0; break;
                        case 1:
                            bx = nBlocksPerRow - 1;
                            by = nBlocksPerCol - 1;
                            break;
                        case 2:
                            // one block past the last row/col
                            bx = nBlocksPerRow - 1;
                            by = nBlocksPerCol;
                            break;
                        case 3:
                            bx = nBlocksPerRow;
                            by = nBlocksPerCol - 1;
                            break;
                        default:
                            bx = (int)(seed % (unsigned)(nBlocksPerRow + 2));
                            by = (int)((seed >> 8) %
                                       (unsigned)(nBlocksPerCol + 2));
                            break;
                    }
                    if( bx < 0 ) bx = 0;
                    if( by < 0 ) by = 0;

                    // BLOCK_OFFSET_x_y in the TIFF domain -> GetMetadataItem ->
                    // IsBlockAvailable(nBlockId) with nBlockId = bx + by*nBPR.
                    const char* pszItemOff =
                        CPLSPrintf("BLOCK_OFFSET_%d_%d", bx, by);
                    poBand->GetMetadataItem(pszItemOff, "TIFF");

                    const char* pszItemSize =
                        CPLSPrintf("BLOCK_SIZE_%d_%d", bx, by);
                    poBand->GetMetadataItem(pszItemSize, "TIFF");
                }
            }
        }

        GDALClose(hSrcDS);
    }

    CPLPopErrorHandler();
    VSIUnlink("/vsimem/test.tar");

    return 0;
}