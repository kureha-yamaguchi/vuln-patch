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
    // Keep the reference harness byte-to-API mapping EXACTLY: the whole input
    // becomes /vsimem/test.tar, the TIFF comes from the tar member "in".
    VSILFILE* fp = VSIFileFromMemBuffer( "/vsimem/test.tar",
            reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)), size, FALSE );
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // New route: open the embedded TIFF directly and drive
    // GDALGetDataCoverageStatus (the H6 public entry) over the whole raster.
    GDALDatasetH hSrcDS = GDALOpen( "/vsitar//vsimem/test.tar/in", GA_ReadOnly );
    if( hSrcDS != NULL )
    {
        const int nBands = GDALGetRasterCount(hSrcDS);
        const int nXSize = GDALGetRasterXSize(hSrcDS);
        const int nYSize = GDALGetRasterYSize(hSrcDS);

        if( nBands >= 1 && nXSize > 0 && nYSize > 0 )
        {
            // Carve a coverage window from the fuzz bytes so the fuzzer owns
            // it; clamp only enough to keep within the declared raster, but do
            // NOT clamp the block-id range that IsBlockAvailable will index.
            int nWinXOff = 0;
            int nWinYOff = 0;
            int nWinXSize = nXSize;
            int nWinYSize = nYSize;

            if( size >= 4 )
            {
                // Use the tail bytes (unlikely to disturb the parsed TIFF
                // state) to pick a window variant.
                const uint8_t* tail = data + (size - 4);
                unsigned sel = tail[0];
                if( (sel & 0x3) != 0 )
                {
                    // Full-raster window: spans every block -> drives the
                    // highest nBlockId, which is the overflow trigger.
                    nWinXOff = 0;
                    nWinYOff = 0;
                    nWinXSize = nXSize;
                    nWinYSize = nYSize;
                }
                else
                {
                    nWinXOff = (tail[1] % (unsigned)nXSize);
                    nWinYOff = (tail[2] % (unsigned)nYSize);
                    nWinXSize = nXSize - nWinXOff;
                    nWinYSize = nYSize - nWinYOff;
                    if( nWinXSize < 1 ) nWinXSize = 1;
                    if( nWinYSize < 1 ) nWinYSize = 1;
                }
            }

            GDALRasterBandH hBand = GDALGetRasterBand(hSrcDS, 1);
            if( hBand != NULL )
            {
                double dfDataPct = 0.0;
                int eStatus = GDALGetDataCoverageStatus(
                    hBand, nWinXOff, nWinYOff, nWinXSize, nWinYSize,
                    0, &dfDataPct);
                (void)eStatus;

                // Also exercise all bands' coverage over the full raster, so
                // separate-planar layouts reach the per-band block id offset.
                for( int iBand = 1; iBand <= nBands; ++iBand )
                {
                    GDALRasterBandH hB = GDALGetRasterBand(hSrcDS, iBand);
                    if( hB == NULL ) continue;
                    double dfPct = 0.0;
                    GDALGetDataCoverageStatus(
                        hB, 0, 0, nXSize, nYSize, 0, &dfPct);
                }
            }
        }

        GDALClose(hSrcDS);
    }

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/test.tar");
    return 0;
}