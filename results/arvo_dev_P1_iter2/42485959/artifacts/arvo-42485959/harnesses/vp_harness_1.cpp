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

static bool SourceTooBig(GDALDatasetH hSrcDS)
{
    GDALDataset* poSrcDS = reinterpret_cast<GDALDataset*>(hSrcDS);
    double dfSize = static_cast<double>(poSrcDS->GetRasterCount()) *
                    poSrcDS->GetRasterXSize() *
                    poSrcDS->GetRasterYSize();
    if( poSrcDS->GetRasterCount() )
        dfSize *= GDALGetDataTypeSizeBytes(
            poSrcDS->GetRasterBand(1)->GetRasterDataType());
    return dfSize > 10e6;
}

static void TranslateAndReopen(GDALDatasetH hSrcDS, char** papszArgv,
                               const char* pszDest, bool bIsISIS3)
{
    GDALTranslateOptions* psOptions = GDALTranslateOptionsNew(papszArgv, NULL);
    if( psOptions == NULL )
        return;
    GDALDatasetH hOutDS = GDALTranslate(pszDest, hSrcDS, psOptions, NULL);
    GDALTranslateOptionsFree(psOptions);
    if( hOutDS != NULL )
    {
        // Exercise label/JSON metadata paths on the created dataset
        char** papszMD = GDALGetMetadata(hOutDS, "json:ISIS3");
        (void)papszMD;
        GDALClose(hOutDS);
    }
    if( bIsISIS3 )
    {
        // Reopen what was written: drives label parsing / JSON rebuild
        GDALDatasetH hReDS = GDALOpen(pszDest, GA_ReadOnly);
        if( hReDS != NULL )
        {
            char** papszMD = GDALGetMetadata(hReDS, "json:ISIS3");
            (void)papszMD;
            GDALDatasetH hRe2 = NULL;
            if( !SourceTooBig(hReDS) )
            {
                char** papszArgv2 = NULL;
                papszArgv2 = CSLAddString(papszArgv2, "-of");
                papszArgv2 = CSLAddString(papszArgv2, "ISIS3");
                GDALTranslateOptions* ps2 = GDALTranslateOptionsNew(papszArgv2, NULL);
                if( ps2 )
                {
                    hRe2 = GDALTranslate("/vsimem/out2.lbl", hReDS, ps2, NULL);
                    GDALTranslateOptionsFree(ps2);
                }
                CSLDestroy(papszArgv2);
            }
            if( hRe2 )
                GDALClose(hRe2);
            GDALClose(hReDS);
        }
        GDALDriverH hDrv = GDALGetDriverByName("ISIS3");
        if( hDrv )
        {
            GDALDeleteDataset(hDrv, "/vsimem/out2.lbl");
            GDALDeleteDataset(hDrv, pszDest);
        }
    }
    VSIUnlink(pszDest);
    VSIUnlink("/vsimem/out.cub");
    VSIUnlink("/vsimem/out.tif");
    VSIUnlink("/vsimem/out2.lbl");
    VSIUnlink("/vsimem/out2.cub");
    VSIUnlink("/vsimem/out2.tif");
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
        if( !SourceTooBig(hSrcDS) )
        {
            // 1) Same as reference: user-controlled command line.
            bool bUserISIS3 = false;
            for( char** p = papszArgv; p && *p; ++p )
                if( EQUAL(*p, "ISIS3") ) bUserISIS3 = true;
            TranslateAndReopen(hSrcDS, papszArgv,
                               bUserISIS3 ? "/vsimem/out.lbl" : "/vsimem/out",
                               bUserISIS3);

            // 2) Forced ISIS3 output to drive ISIS3Dataset::BuildLabel and
            //    the CPLJsonObject construction/insert/assignment paths.
            const char* apszLoc[] = { "LABEL", "EXTERNAL", "GEOTIFF" };
            unsigned char sel = len ? buf[len - 1] : 0;
            char** papszISIS = NULL;
            papszISIS = CSLAddString(papszISIS, "-limit_outsize");
            papszISIS = CSLAddString(papszISIS, "1000000");
            papszISIS = CSLAddString(papszISIS, "-of");
            papszISIS = CSLAddString(papszISIS, "ISIS3");
            papszISIS = CSLAddString(papszISIS, "-co");
            papszISIS = CSLAddString(papszISIS,
                CPLSPrintf("DATA_LOCATION=%s", apszLoc[sel % 3]));
            if( sel & 0x4 )
            {
                papszISIS = CSLAddString(papszISIS, "-co");
                papszISIS = CSLAddString(papszISIS, "USE_SRC_LABEL=NO");
            }
            if( sel & 0x8 )
            {
                papszISIS = CSLAddString(papszISIS, "-co");
                papszISIS = CSLAddString(papszISIS, "USE_SRC_HISTORY=NO");
            }
            TranslateAndReopen(hSrcDS, papszISIS, "/vsimem/out.lbl", true);
            CSLDestroy(papszISIS);
        }
        GDALClose(hSrcDS);
    }

    CSLDestroy(papszArgv);
    CPLPopErrorHandler();
    VSIUnlink("/vsimem/test.tar");
    return 0;
}