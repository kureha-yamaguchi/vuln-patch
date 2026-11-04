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
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *buf, size_t len);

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

static bool SizeIsReasonable(GDALDatasetH hDS)
{
    const int nBands = GDALGetRasterCount(hDS);
    const int nX = GDALGetRasterXSize(hDS);
    const int nY = GDALGetRasterYSize(hDS);
    if( nBands <= 0 || nX <= 0 || nY <= 0 )
        return false;
    if( nBands > 16 )
        return false;
    const vsi_l_offset nPix = static_cast<vsi_l_offset>(nX) * nY * nBands;
    return nPix <= 1000000;
}

// New route: drive the opened source through the ISIS3 writer
// (CreateCopy -> ISIS3Dataset::BuildLabel -> CPLJsonObject operator[]/
// insert/add/operator=) and then read the produced label back, including
// the json:ISIS3 metadata domain.
static void ExerciseISIS3Writer(GDALDatasetH hSrcDS, const uint8_t* buf,
                                size_t len)
{
    GDALDriverH hDrv = GDALGetDriverByName("ISIS3");
    if( hDrv == NULL )
        return;
    if( !SizeIsReasonable(hSrcDS) )
        return;

    char** papszOpts = NULL;
    // Pick a few creation options from the input's last byte so the fuzzer
    // can toggle label-building branches.
    const uint8_t sel = len ? buf[len - 1] : 0;
    if( sel & 1 )
        papszOpts = CSLSetNameValue(papszOpts, "USE_SRC_LABEL", "NO");
    if( sel & 2 )
        papszOpts = CSLSetNameValue(papszOpts, "USE_SRC_MAPPING", "YES");
    if( sel & 4 )
        papszOpts = CSLSetNameValue(papszOpts, "USE_SRC_HISTORY", "NO");
    if( sel & 8 )
        papszOpts = CSLSetNameValue(papszOpts, "ADD_GDAL_HISTORY", "NO");

    const char* pszOut = "/vsimem/isis3_out.lbl";
    GDALDatasetH hOut = GDALCreateCopy(hDrv, pszOut, hSrcDS, FALSE,
                                       papszOpts, NULL, NULL);
    CSLDestroy(papszOpts);
    if( hOut != NULL )
    {
        char** papszJson = GDALGetMetadata(hOut, "json:ISIS3");
        (void)papszJson;
        GDALClose(hOut);

        GDALDatasetH hRe = GDALOpen(pszOut, GA_ReadOnly);
        if( hRe != NULL )
        {
            char** papszJson2 = GDALGetMetadata(hRe, "json:ISIS3");
            (void)papszJson2;
            if( GDALGetRasterCount(hRe) > 0 )
            {
                GDALRasterBandH hBand = GDALGetRasterBand(hRe, 1);
                if( hBand != NULL )
                {
                    double adf[2] = {0, 0};
                    GDALComputeRasterMinMax(hBand, TRUE, adf);
                }
            }
            GDALClose(hRe);
        }
    }
    VSIUnlink(pszOut);
    VSIUnlink("/vsimem/isis3_out.cub");
    VSIUnlink("/vsimem/isis3_out.lbl.aux.xml");
}

int LLVMFuzzerTestOneInput(const uint8_t *buf, size_t len)
{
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

    GDALDatasetH hSrcDS = GDALOpen( "/vsitar//vsimem/test.tar/in", GA_ReadOnly );
    if( hSrcDS != NULL )
    {
        // New route first: ISIS3 writer / label builder.
        ExerciseISIS3Writer(hSrcDS, buf, len);

        // Then the generic translate path, as the reference harness does.
        GDALTranslateOptions* psOptions =
            GDALTranslateOptionsNew(papszArgv, NULL);
        if( psOptions )
        {
            if( SizeIsReasonable(hSrcDS) )
            {
                GDALDatasetH hOutDS = GDALTranslate("/vsimem/out", hSrcDS,
                                                    psOptions, NULL);
                if( hOutDS )
                {
                    if( GDALGetRasterCount(hOutDS) > 0 )
                    {
                        GDALRasterBandH hBand = GDALGetRasterBand(hOutDS, 1);
                        if( hBand != NULL )
                        {
                            double adf[2] = {0, 0};
                            GDALComputeRasterMinMax(hBand, TRUE, adf);
                        }
                    }
                    GDALClose(hOutDS);
                }
            }
            GDALTranslateOptionsFree(psOptions);
        }
        GDALClose(hSrcDS);
    }
    CSLDestroy(papszArgv);

    VSIUnlink("/vsimem/out");
    VSIUnlink("/vsimem/test.tar");

    CPLPopErrorHandler();
    return 0;
}