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

static bool SmallEnough(GDALDatasetH hDS)
{
    GDALDataset* poDS = reinterpret_cast<GDALDataset*>(hDS);
    const int nBands = poDS->GetRasterCount();
    vsi_l_offset nSize = static_cast<vsi_l_offset>(nBands > 0 ? nBands : 1) *
                         static_cast<vsi_l_offset>(poDS->GetRasterXSize()) *
                         static_cast<vsi_l_offset>(poDS->GetRasterYSize());
    if( nBands > 0 )
        nSize *= GDALGetDataTypeSizeBytes(
            poDS->GetRasterBand(1)->GetRasterDataType());
    return nSize < 10 * 1024 * 1024;
}

static void CleanVsimemExceptInput()
{
    char** papszFiles = VSIReadDir("/vsimem/");
    for( int i = 0; papszFiles && papszFiles[i]; i++ )
    {
        if( strcmp(papszFiles[i], "test.tar") == 0 ||
            strcmp(papszFiles[i], ".") == 0 ||
            strcmp(papszFiles[i], "..") == 0 )
            continue;
        VSIUnlink(CPLSPrintf("/vsimem/%s", papszFiles[i]));
    }
    CSLDestroy(papszFiles);
}

static void ExerciseISIS3(GDALDatasetH hSrcDS, uint8_t selector)
{
    // Read ISIS3 JSON label from source (if source is ISIS3 this walks
    // CPLJsonObject operator[]/insert/add/operator=).
    char** papszMD = GDALGetMetadata(hSrcDS, "json:ISIS3");
    (void)papszMD;
    GDALGetMetadataDomainList(hSrcDS);

    GDALDriverH hDrv = GDALGetDriverByName("ISIS3");
    if( hDrv == NULL )
        return;
    if( GDALGetRasterCount(hSrcDS) == 0 )
        return;
    if( !SmallEnough(hSrcDS) )
        return;

    char** papszCO = NULL;
    switch( selector % 4 )
    {
        case 0: papszCO = CSLSetNameValue(papszCO, "DATA_LOCATION", "LABEL"); break;
        case 1: papszCO = CSLSetNameValue(papszCO, "DATA_LOCATION", "EXTERNAL"); break;
        case 2: papszCO = CSLSetNameValue(papszCO, "DATA_LOCATION", "GEOTIFF"); break;
        default: break;
    }
    if( selector & 0x4 )
        papszCO = CSLSetNameValue(papszCO, "USE_SRC_LABEL", "YES");
    else
        papszCO = CSLSetNameValue(papszCO, "USE_SRC_LABEL", "NO");
    if( selector & 0x8 )
        papszCO = CSLSetNameValue(papszCO, "USE_SRC_MAPPING", "YES");
    if( selector & 0x10 )
        papszCO = CSLSetNameValue(papszCO, "USE_SRC_HISTORY", "NO");
    if( selector & 0x20 )
        papszCO = CSLSetNameValue(papszCO, "ADD_GDAL_HISTORY", "NO");

    // CreateCopy -> ISIS3Dataset::BuildLabel on close
    GDALDatasetH hOut = GDALCreateCopy(hDrv, "/vsimem/isis3_out.lbl", hSrcDS,
                                       FALSE, papszCO, NULL, NULL);
    CSLDestroy(papszCO);
    if( hOut != NULL )
    {
        // Overwrite JSON label from source label to drive operator=/insert
        char** papszJson = GDALGetMetadata(hSrcDS, "json:ISIS3");
        if( papszJson && papszJson[0] )
            GDALSetMetadata(hOut, papszJson, "json:ISIS3");
        GDALGetMetadata(hOut, "json:ISIS3");
        GDALClose(hOut);
    }

    // Re-open what we wrote and read back its label.
    GDALDatasetH hReopen = GDALOpen("/vsimem/isis3_out.lbl", GA_ReadOnly);
    if( hReopen != NULL )
    {
        GDALGetMetadata(hReopen, "json:ISIS3");
        if( GDALGetRasterCount(hReopen) > 0 )
            GDALChecksumImage(GDALGetRasterBand(hReopen, 1), 0, 0,
                              GDALGetRasterXSize(hReopen) > 256 ? 256 : GDALGetRasterXSize(hReopen),
                              GDALGetRasterYSize(hReopen) > 256 ? 256 : GDALGetRasterYSize(hReopen));
        GDALClose(hReopen);
    }

    // Also exercise update path (rewrite label on close).
    GDALDatasetH hUpd = GDALOpen("/vsimem/isis3_out.lbl", GA_Update);
    if( hUpd != NULL )
    {
        GDALSetMetadataItem(hUpd, "FOO", "BAR", NULL);
        GDALClose(hUpd);
    }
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

    const uint8_t selector = len ? buf[len - 1] : 0;

    if( papszArgv != NULL )
    {
        GDALTranslateOptions* psOptions = GDALTranslateOptionsNew(papszArgv, NULL);
        if( psOptions )
        {
            GDALDatasetH hSrcDS = GDALOpen( "/vsitar//vsimem/test.tar/in", GA_ReadOnly );
            if( hSrcDS != NULL )
            {
                if( SmallEnough(hSrcDS) )
                {
                    GDALDatasetH hOutDS = GDALTranslate("/vsimem/out", hSrcDS,
                                                        psOptions, NULL);
                    if( hOutDS )
                        GDALClose(hOutDS);
                }
                ExerciseISIS3(hSrcDS, selector);
                GDALClose(hSrcDS);
            }
            GDALTranslateOptionsFree(psOptions);
        }
    }
    CSLDestroy(papszArgv);

    CleanVsimemExceptInput();
    VSIUnlink("/vsimem/test.tar");

    CPLPopErrorHandler();
    return 0;
}