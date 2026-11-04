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

static void CleanupOutputs()
{
    VSIUnlink("/vsimem/isis3out/out.cub");
    VSIUnlink("/vsimem/isis3out/out.lbl");
    VSIUnlink("/vsimem/isis3out/out.tif");
    VSIUnlink("/vsimem/isis3out/out.cub.aux.xml");
    VSIUnlink("/vsimem/isis3out/out.lbl.aux.xml");
    VSIUnlink("/vsimem/isis3out/out2.cub");
    VSIUnlink("/vsimem/isis3out/out2.cub.aux.xml");
}

int LLVMFuzzerTestOneInput(const uint8_t *buf, size_t len)
{
    VSILFILE* fp = VSIFileFromMemBuffer( "/vsimem/test.tar",
            reinterpret_cast<GByte*>(const_cast<uint8_t*>(buf)), len, FALSE );
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Option selector derived from the trailing byte (does not alter the
    // byte mapping of the archive itself).
    const unsigned char sel = len ? buf[len - 1] : 0;

    GDALDriverH hISIS3 = GDALGetDriverByName("ISIS3");
    GDALDatasetH hSrcDS = GDALOpen( "/vsitar//vsimem/test.tar/in", GA_ReadOnly );
    if( hSrcDS != NULL && hISIS3 != NULL )
    {
        const int nBands = GDALGetRasterCount(hSrcDS);
        const int nX = GDALGetRasterXSize(hSrcDS);
        const int nY = GDALGetRasterYSize(hSrcDS);
        double dfPixels = static_cast<double>(nX) * nY * (nBands ? nBands : 1);
        if( nBands > 0 && nBands <= 16 && dfPixels <= 1e6 )
        {
            // Pull the source's ISIS3 JSON label (if any) - exercises
            // CPLJsonObject serialization paths on the source side.
            char** papszSrcJson = GDALGetMetadata(hSrcDS, "json:ISIS3");

            char** papszOptions = NULL;
            switch( sel & 3 )
            {
                case 0: break;
                case 1:
                    papszOptions = CSLSetNameValue(papszOptions,
                                                   "DATA_LOCATION", "EXTERNAL");
                    break;
                case 2:
                    papszOptions = CSLSetNameValue(papszOptions,
                                                   "DATA_LOCATION", "GEOTIFF");
                    break;
                case 3:
                    papszOptions = CSLSetNameValue(papszOptions,
                                                   "USE_SRC_LABEL", "NO");
                    break;
            }
            if( sel & 4 )
                papszOptions = CSLSetNameValue(papszOptions,
                                               "USE_SRC_HISTORY", "NO");
            if( sel & 8 )
                papszOptions = CSLSetNameValue(papszOptions,
                                               "ADD_GDAL_HISTORY", "NO");
            if( sel & 16 )
                papszOptions = CSLSetNameValue(papszOptions,
                                               "TILED", "YES");
            if( (sel & 32) && papszSrcJson && papszSrcJson[0] )
                papszOptions = CSLSetNameValue(papszOptions,
                                               "USE_SRC_MAPPING", "YES");

            // ISIS3 Create/CreateCopy -> ISIS3Dataset::BuildLabel on close,
            // which builds the label via CPLJsonObject operator[], add,
            // insert and operator=.
            GDALDatasetH hOutDS = GDALCreateCopy( hISIS3,
                    "/vsimem/isis3out/out.cub", hSrcDS, FALSE,
                    papszOptions, NULL, NULL );
            CSLDestroy(papszOptions);
            if( hOutDS != NULL )
            {
                GDALFlushCache(hOutDS);
                GDALClose(hOutDS);

                // Re-open the produced label: parses the JSON label back.
                GDALDatasetH hReDS = GDALOpen("/vsimem/isis3out/out.cub",
                                              GA_Update);
                if( hReDS == NULL )
                    hReDS = GDALOpen("/vsimem/isis3out/out.lbl", GA_Update);
                if( hReDS != NULL )
                {
                    char** papszJson = GDALGetMetadata(hReDS, "json:ISIS3");
                    if( papszJson && papszJson[0] )
                    {
                        // Write the label back: in update mode this replaces
                        // the internal JSON label and forces BuildLabel again.
                        char** papszCopy = CSLDuplicate(papszJson);
                        GDALSetMetadata(hReDS, papszCopy, "json:ISIS3");
                        CSLDestroy(papszCopy);
                    }
                    if( papszSrcJson && papszSrcJson[0] && (sel & 64) )
                    {
                        // Inject the source label into the output.
                        GDALSetMetadata(hReDS, papszSrcJson, "json:ISIS3");
                    }
                    if( GDALGetRasterCount(hReDS) > 0 )
                    {
                        GDALRasterBandH hBand = GDALGetRasterBand(hReDS, 1);
                        GDALChecksumImage(hBand, 0, 0,
                                          GDALGetRasterXSize(hReDS),
                                          GDALGetRasterYSize(hReDS));
                    }
                    GDALClose(hReDS);
                }

                // Chain: ISIS3 -> ISIS3 copy, using the output's own label as
                // source label (USE_SRC_LABEL default YES).
                if( sel & 128 )
                {
                    GDALDatasetH hRe2 = GDALOpen("/vsimem/isis3out/out.cub",
                                                 GA_ReadOnly);
                    if( hRe2 != NULL )
                    {
                        GDALDatasetH hOut2 = GDALCreateCopy( hISIS3,
                                "/vsimem/isis3out/out2.cub", hRe2, FALSE,
                                NULL, NULL, NULL );
                        if( hOut2 )
                            GDALClose(hOut2);
                        GDALClose(hRe2);
                    }
                }
            }
        }
        GDALClose(hSrcDS);
    }
    else if( hSrcDS != NULL )
    {
        GDALClose(hSrcDS);
    }

    CleanupOutputs();
    VSIUnlink("/vsimem/test.tar");
    CPLPopErrorHandler();
    return 0;
}