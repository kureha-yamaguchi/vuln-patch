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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // Same bytes-to-API mapping as the reference harness: stash the raw
    // input as a tar in /vsimem and open "in" from it.
    VSILFILE* fp = VSIFileFromMemBuffer( "/vsimem/test.tar",
            reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)), size, FALSE );
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hSrcDS = GDALOpen( "/vsitar//vsimem/test.tar/in", GA_ReadOnly );
    if( hSrcDS != NULL )
    {
        // Guard against absurdly large rasters so we don't run out of memory
        // before we get to exercise the ISIS3 label-building code.
        int nXSize = GDALGetRasterXSize(hSrcDS);
        int nYSize = GDALGetRasterYSize(hSrcDS);
        int nBands = GDALGetRasterCount(hSrcDS);
        double dfPixels =
            static_cast<double>(nXSize) * static_cast<double>(nYSize) *
            static_cast<double>(nBands < 1 ? 1 : nBands);

        if( nXSize > 0 && nYSize > 0 && dfPixels <= 1000000.0 )
        {
            // NEW ROUTE: drive the parsed ISIS3 source through a CreateCopy
            // into the ISIS3 driver. This exercises ISIS3Dataset::BuildLabel()
            // and the CPLJsonObject machinery (operator[], insert, add, copy
            // assignment) that none of the generic GDALTranslate harnesses
            // reach -- the same region named in the crash.
            GDALDriverH hDriver = GDALGetDriverByName("ISIS3");
            if( hDriver != NULL )
            {
                char** papszOptions = NULL;
                // Exercise the label-building / JSON-template option paths.
                papszOptions = CSLSetNameValue(papszOptions,
                                               "DATA_LOCATION", "LABEL");
                papszOptions = CSLSetNameValue(papszOptions,
                                               "USE_SRC_LABEL", "YES");
                papszOptions = CSLSetNameValue(papszOptions,
                                               "USE_SRC_HISTORY", "YES");
                papszOptions = CSLSetNameValue(papszOptions,
                                               "ADD_GDAL_HISTORY", "YES");

                GDALDatasetH hOutDS = GDALCreateCopy(
                    hDriver, "/vsimem/out.cub", hSrcDS,
                    FALSE, papszOptions, NULL, NULL );
                if( hOutDS != NULL )
                {
                    GDALClose(hOutDS);
                }
                CSLDestroy(papszOptions);
                VSIUnlink("/vsimem/out.cub");
                VSIUnlink("/vsimem/out.lbl");
            }

            // Also exercise a second CreateCopy path with the label written to
            // an external file -- a different BuildLabel() branch.
            if( hDriver != NULL )
            {
                char** papszOptions2 = NULL;
                papszOptions2 = CSLSetNameValue(papszOptions2,
                                                "DATA_LOCATION", "EXTERNAL");
                GDALDatasetH hOutDS2 = GDALCreateCopy(
                    hDriver, "/vsimem/out2.cub", hSrcDS,
                    FALSE, papszOptions2, NULL, NULL );
                if( hOutDS2 != NULL )
                {
                    GDALClose(hOutDS2);
                }
                CSLDestroy(papszOptions2);
                VSIUnlink("/vsimem/out2.cub");
                VSIUnlink("/vsimem/out2.lbl");
                VSIUnlink("/vsimem/out2.cub.aux.xml");
            }
        }

        GDALClose(hSrcDS);
    }

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/test.tar");
    return 0;
}