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

extern "C" int LLVMFuzzerInitialize(int* argc, char*** argv);
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerInitialize(int* /*argc*/, char*** argv)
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

int LLVMFuzzerTestOneInput(const uint8_t *buf, size_t len)
{
    // Keep the reference harness's exact byte-to-API mapping: the whole input
    // is a FUZZER_FRIENDLY_ARCHIVE placed in /vsimem and opened via /vsitar.
    VSILFILE* fp = VSIFileFromMemBuffer( "/vsimem/test.tar",
            reinterpret_cast<GByte*>(const_cast<uint8_t*>(buf)), len, FALSE );
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    char** papszArgv = NULL;
    papszArgv = CSLAddString(papszArgv, "-limit_outsize");
    papszArgv = CSLAddString(papszArgv, "1000000");

    fp = VSIFOpenL("/vsitar//vsimem/test.tar/cmd.txt", "rb");
    if( fp != NULL )
    {
        const char* pszLine = NULL;
        while( (pszLine = CPLReadLineL(fp)) != NULL )
        {
            if( !EQUAL(pszLine, "-limit_outsize") )
                papszArgv = CSLAddString(papszArgv, pszLine);
        }
        VSIFCloseL(fp);
    }

    if( papszArgv != NULL )
    {
        GDALTranslateOptions* psOptions =
            GDALTranslateOptionsNew(papszArgv, NULL);
        if( psOptions )
        {
            GDALDatasetH hSrcDS =
                GDALOpen( "/vsitar//vsimem/test.tar/in", GA_ReadOnly );
            if( hSrcDS != NULL )
            {
                // -------------------------------------------------------------
                // H6 EXPLORATION: drive the same parsed dataset state through
                // GDALGetDataCoverageStatus, a DIFFERENT public entry point
                // into GTiffRasterBand::IGetDataCoverageStatus -> IsBlockAvailable
                // than the CreateCopy coverage-scan path the PoC uses.
                // We ask coverage for windows spanning (and over-spanning) the
                // whole raster on every band, so nBlockId sweeps the full strip
                // range and hits the unchecked td_stripoffset/td_stripbytecount
                // index for any block id up to tdir_count.
                // This runs BEFORE the anchored GDALTranslate so that on the
                // fixed build the new route is fully explored.
                // -------------------------------------------------------------
                const int nBands = GDALGetRasterCount(hSrcDS);
                const int nXSize = GDALGetRasterXSize(hSrcDS);
                const int nYSize = GDALGetRasterYSize(hSrcDS);
                if( nXSize > 0 && nYSize > 0 )
                {
                    for( int iBand = 1; iBand <= nBands && iBand <= 8; ++iBand )
                    {
                        GDALRasterBandH hBand =
                            GDALGetRasterBand(hSrcDS, iBand);
                        if( hBand == NULL )
                            continue;

                        double dfPct = 0.0;
                        // whole-raster window
                        int eStatus = GDALGetDataCoverageStatus(
                            hBand, 0, 0, nXSize, nYSize, 0, &dfPct);
                        (void)eStatus;

                        // a window shifted/oversized to push block ids high;
                        // IGetDataCoverageStatus clamps internally via block
                        // math, exercising the same index path for other ids.
                        dfPct = 0.0;
                        eStatus = GDALGetDataCoverageStatus(
                            hBand,
                            nXSize > 1 ? nXSize / 2 : 0,
                            nYSize > 1 ? nYSize / 2 : 0,
                            nXSize, nYSize,
                            GDAL_DATA_COVERAGE_STATUS_DATA,
                            &dfPct);
                        (void)eStatus;
                    }
                }

                // -------------------------------------------------------------
                // ANCHOR: reproduce the PoC path exactly (GDALTranslate ->
                // GDALCreateCopy -> GDALDatasetCopyWholeRaster ->
                // IGetDataCoverageStatus -> IsBlockAvailable).
                // -------------------------------------------------------------
                GDALDatasetH hOutDS = GDALTranslate(
                    "/vsimem/out.tif", hSrcDS, psOptions, NULL);
                if( hOutDS != NULL )
                    GDALClose(hOutDS);

                GDALClose(hSrcDS);
            }
            GDALTranslateOptionsFree(psOptions);
        }
    }

    CSLDestroy(papszArgv);
    CPLPopErrorHandler();

    VSIUnlink("/vsimem/out.tif");
    VSIUnlink("/vsimem/test.tar");

    return 0;
}