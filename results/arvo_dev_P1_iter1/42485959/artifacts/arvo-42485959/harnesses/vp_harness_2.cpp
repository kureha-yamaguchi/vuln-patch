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
#include <vector>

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

static void ReadSmallWindow(GDALDatasetH hDS)
{
    if( hDS == NULL || GDALGetRasterCount(hDS) == 0 )
        return;
    int nX = GDALGetRasterXSize(hDS);
    int nY = GDALGetRasterYSize(hDS);
    if( nX <= 0 || nY <= 0 )
        return;
    int w = nX < 64 ? nX : 64;
    int h = nY < 64 ? nY : 64;
    std::vector<double> buffer(static_cast<size_t>(w) * h);
    GDALRasterBandH hBand = GDALGetRasterBand(hDS, 1);
    if( hBand )
    {
        CPL_IGNORE_RET_VAL(GDALRasterIO(hBand, GF_Read, 0, 0, w, h,
                                        &buffer[0], w, h, GDT_Float64, 0, 0));
    }
    char** papszMD = GDALGetMetadata(hDS, "json:ISIS3");
    (void)papszMD;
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
            if( !EQUAL(pszLine, "-limit_outsize") &&
                !EQUAL(pszLine, "-of") )
                papszArgv = CSLAddString(papszArgv, pszLine);
        }
        VSIFCloseL(fp);
    }

    GDALDatasetH hSrcDS = GDALOpen( "/vsitar//vsimem/test.tar/in", GA_ReadOnly );
    if( hSrcDS != NULL )
    {
        ReadSmallWindow(hSrcDS);

        int nX = GDALGetRasterXSize(hSrcDS);
        int nY = GDALGetRasterYSize(hSrcDS);
        int nBands = GDALGetRasterCount(hSrcDS);
        bool bSmall = nBands > 0 && nBands < 16 && nX > 0 && nY > 0 &&
                      static_cast<double>(nX) * nY * nBands < 1e6;

        // 1) Generic translate with the user-supplied args (as reference).
        GDALTranslateOptions* psOptions =
            GDALTranslateOptionsNew(papszArgv, NULL);
        if( psOptions )
        {
            GDALDatasetH hOutDS = GDALTranslate("/vsimem/out", hSrcDS,
                                                psOptions, NULL);
            if( hOutDS )
                GDALClose(hOutDS);
            GDALTranslateOptionsFree(psOptions);
        }

        // 2) Translate to ISIS3 to drive ISIS3Dataset::BuildLabel and the
        //    CPLJsonObject machinery in isis3dataset.cpp.
        if( bSmall )
        {
            char** papszISIS = NULL;
            papszISIS = CSLAddString(papszISIS, "-of");
            papszISIS = CSLAddString(papszISIS, "ISIS3");
            papszISIS = CSLAddString(papszISIS, "-ot");
            papszISIS = CSLAddString(papszISIS, "Float32");
            if( len > 0 && (buf[len - 1] & 1) )
            {
                papszISIS = CSLAddString(papszISIS, "-co");
                papszISIS = CSLAddString(papszISIS, "DATA_LOCATION=GEOTIFF");
            }
            if( len > 1 && (buf[len - 2] & 1) )
            {
                papszISIS = CSLAddString(papszISIS, "-co");
                papszISIS = CSLAddString(papszISIS, "USE_SRC_LABEL=NO");
            }
            GDALTranslateOptions* psISIS =
                GDALTranslateOptionsNew(papszISIS, NULL);
            if( psISIS )
            {
                GDALDatasetH hOut = GDALTranslate("/vsimem/out.lbl", hSrcDS,
                                                  psISIS, NULL);
                if( hOut )
                {
                    GDALSetMetadataItem(hOut, "fuzz", "1", NULL);
                    GDALClose(hOut);
                    GDALDatasetH hReopen =
                        GDALOpen("/vsimem/out.lbl", GA_ReadOnly);
                    if( hReopen )
                    {
                        ReadSmallWindow(hReopen);
                        GDALClose(hReopen);
                    }
                }
                GDALTranslateOptionsFree(psISIS);
            }
            CSLDestroy(papszISIS);
            VSIUnlink("/vsimem/out.lbl");
            VSIUnlink("/vsimem/out.tif");
            VSIUnlink("/vsimem/out.cub");
        }

        GDALClose(hSrcDS);
    }

    CSLDestroy(papszArgv);
    VSIUnlink("/vsimem/out");

    CPLPopErrorHandler();
    VSIUnlink("/vsimem/test.tar");
    return 0;
}