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

    // Force the ISIS3 writer so that ISIS3Dataset::BuildLabel and the
    // CPLJsonObject machinery of isis3dataset.cpp is exercised.
    papszArgv = CSLAddString(papszArgv, "-of");
    papszArgv = CSLAddString(papszArgv, "ISIS3");

    const uint8_t sel = len ? buf[len - 1] : 0;
    const char* apszLoc[] = { "LABEL", "EXTERNAL", "GEOTIFF" };
    papszArgv = CSLAddString(papszArgv, "-co");
    papszArgv = CSLAddString(papszArgv,
        CPLSPrintf("DATA_LOCATION=%s", apszLoc[sel % 3]));
    if( sel & 0x4 )
    {
        papszArgv = CSLAddString(papszArgv, "-co");
        papszArgv = CSLAddString(papszArgv, "USE_SRC_LABEL=NO");
    }

    GDALDatasetH hSrcDS = GDALOpen( "/vsitar//vsimem/test.tar/in", GA_ReadOnly );
    if( hSrcDS != NULL )
    {
        // Exercise the JSON label serialization on the read side too.
        char** papszMD = GDALGetMetadata(hSrcDS, "json:ISIS3");
        (void)papszMD;
        GDALGetMetadataDomainList(hSrcDS);

        GDALDataset* poSrcDS = reinterpret_cast<GDALDataset*>(hSrcDS);
        vsi_l_offset nSize =
            static_cast<vsi_l_offset>(poSrcDS->GetRasterCount()) *
            poSrcDS->GetRasterXSize() *
            poSrcDS->GetRasterYSize();
        if( nSize < 10 * 1000 * 1000 )
        {
            GDALTranslateOptions* psOptions =
                GDALTranslateOptionsNew(papszArgv, NULL);
            if( psOptions )
            {
                GDALDatasetH hOutDS = GDALTranslate("/vsimem/out.cub",
                                                    hSrcDS, psOptions, NULL);
                if( hOutDS )
                {
                    GDALGetMetadata(hOutDS, "json:ISIS3");
                    GDALClose(hOutDS);

                    // Re-open the written output: parses the label we built.
                    GDALDatasetH hReDS = GDALOpen("/vsimem/out.cub",
                                                  GA_ReadOnly);
                    if( hReDS )
                    {
                        GDALGetMetadata(hReDS, "json:ISIS3");
                        GDALClose(hReDS);
                    }
                }
                GDALTranslateOptionsFree(psOptions);
            }
        }
        GDALClose(hSrcDS);
    }
    CSLDestroy(papszArgv);

    VSIUnlink("/vsimem/out.cub");
    VSIUnlink("/vsimem/out.tif");
    VSIUnlink("/vsimem/out.cub.aux.xml");
    VSIUnlink("/vsimem/out.aux.xml");
    VSIUnlink("/vsimem/test.tar");

    CPLPopErrorHandler();
    return 0;
}