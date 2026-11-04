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
    // Same bytes->API mapping as the reference harness: the fuzzed buffer is a
    // tar archive served from /vsimem, from which the ISIS3 driver is reached
    // through "/vsitar//vsimem/test.tar/in".
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)), size, FALSE);
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Open the source dataset - this drives the ISIS3 label parse on read,
    // exercising CPLJsonObject construction on the detection/open path.
    GDALDatasetH hSrcDS = GDALOpen("/vsitar//vsimem/test.tar/in", GA_ReadOnly);
    if( hSrcDS != NULL )
    {
        // Route 1: enumerate metadata domains and fetch each one. The ISIS3
        // driver materialises its JSON-derived metadata (the "json:ISIS3"
        // domain among others) here, walking the parsed CPLJsonObject tree
        // through operator[] / insert / add - a path the generic translate
        // harness does not force.
        char** papszDomains = GDALGetMetadataDomainList(hSrcDS);
        if( papszDomains != NULL )
        {
            for( char** papszIter = papszDomains; *papszIter != NULL; ++papszIter )
            {
                char** papszMD = GDALGetMetadata(hSrcDS, *papszIter);
                (void)papszMD;
            }
            CSLDestroy(papszDomains);
        }
        // Always probe the dedicated ISIS3 JSON metadata domain explicitly.
        (void)GDALGetMetadata(hSrcDS, "json:ISIS3");

        // Route 2: drive BuildLabel() by creating an ISIS3 copy of the source.
        // ISIS3Dataset::BuildLabel() reconstructs the JSON label from the
        // source metadata, rebuilding CPLJsonObject instances along the way -
        // the write-side entry into exactly the region named by the crash.
        GDALDriverH hDrv = GDALGetDriverByName("ISIS3");
        if( hDrv != NULL )
        {
            int nBands = GDALGetRasterCount(hSrcDS);
            int nXSize = GDALGetRasterXSize(hSrcDS);
            int nYSize = GDALGetRasterYSize(hSrcDS);
            // Keep output bounded so we don't blow out memory / time.
            if( nBands > 0 && nBands <= 16 &&
                nXSize > 0 && nXSize <= 4096 &&
                nYSize > 0 && nYSize <= 4096 &&
                static_cast<vsi_l_offset>(nXSize) * nYSize * nBands <= 1000000 )
            {
                char** papszCreateOptions = NULL;
                // Try both with and without label preservation so the JSON
                // round-trip into BuildLabel is forced.
                papszCreateOptions =
                    CSLSetNameValue(papszCreateOptions, "USE_SRC_LABEL", "YES");

                GDALDatasetH hOutDS = GDALCreateCopy(
                    hDrv, "/vsimem/out.lbl", hSrcDS,
                    FALSE, papszCreateOptions, NULL, NULL);
                if( hOutDS != NULL )
                    GDALClose(hOutDS);

                CSLDestroy(papszCreateOptions);

                VSIUnlink("/vsimem/out.lbl");
                VSIUnlink("/vsimem/out.cub");
            }
        }

        GDALClose(hSrcDS);
    }

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/test.tar");
    return 0;
}