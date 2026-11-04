/******************************************************************************
 * Sibling-bug harness for the ISIS3 driver CPLJsonObject region.
 *
 * Root cause: the ISIS3 driver's label-building machinery (CPLJsonObject tree
 * and ISIS3Dataset::BuildLabel) is exercised on the *write* path, not just the
 * read/open path the existing harnesses walk. We open the fuzzed bytes as a
 * source dataset and then drive the ISIS3 *creation* driver (CreateCopy),
 * which calls into ISIS3Dataset::BuildLabel -> CPLJsonObject::operator[] /
 * insert / add / operator= -> CPLJsonObject::CPLJsonObject. That is the
 * uncovered route-in chain listed for the region; the generic GDALTranslate
 * harness never asks for an ISIS3 output and so never reaches BuildLabel.
 ****************************************************************************/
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
    // Same bytes-to-API mapping as the reference harness: the fuzzed buffer is
    // a FUZZER_FRIENDLY_ARCHIVE tar living in /vsimem, with an "in" member.
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        size, FALSE);
    if( fp != nullptr )
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hSrcDS = GDALOpen("/vsitar//vsimem/test.tar/in", GA_ReadOnly);
    if( hSrcDS != nullptr )
    {
        // Guard against absurd sizes before asking a driver to copy it.
        int nXSize = GDALGetRasterXSize(hSrcDS);
        int nYSize = GDALGetRasterYSize(hSrcDS);
        int nBands = GDALGetRasterCount(hSrcDS);

        if( nXSize > 0 && nYSize > 0 && nBands > 0 &&
            static_cast<double>(nXSize) * nYSize * nBands < 1000000.0 )
        {
            GDALDriverH hISIS3 = GDALGetDriverByName("ISIS3");
            if( hISIS3 != nullptr )
            {
                // NEW ROUTE: the ISIS3 creation path. CreateCopy ->
                // ISIS3Dataset::BuildLabel -> CPLJsonObject tree construction.
                // Vary creation options from the fuzzed bytes so mutations can
                // steer BuildLabel's label-merge / template-handling branches.
                char** papszOptions = nullptr;

                // Use some of the input to toggle the DATA_LOCATION option,
                // which changes which label branches BuildLabel takes.
                if( size > 0 )
                {
                    const char* loc =
                        ((data[0] & 1) ? "LABEL" : "EXTERNAL");
                    papszOptions = CSLSetNameValue(papszOptions,
                                                   "DATA_LOCATION", loc);
                }
                if( size > 1 && (data[1] & 1) )
                {
                    papszOptions = CSLSetNameValue(papszOptions,
                                                   "USE_SRC_MAPPING", "YES");
                }

                const char* pszOut = "/vsimem/out.lbl";
                GDALDatasetH hOutDS = GDALCreateCopy(
                    hISIS3, pszOut, hSrcDS,
                    FALSE, papszOptions, nullptr, nullptr);

                if( hOutDS != nullptr )
                {
                    // Re-trigger label access on the written dataset: another
                    // way into the CPLJsonObject-backed metadata.
                    GDALGetMetadata(hOutDS, nullptr);
                    char** domains = GDALGetMetadataDomainList(hOutDS);
                    for( char** d = domains; d && *d; ++d )
                        GDALGetMetadata(hOutDS, *d);
                    CSLDestroy(domains);
                    GDALClose(hOutDS);
                }

                CSLDestroy(papszOptions);

                VSIUnlink(pszOut);
                VSIUnlink("/vsimem/out.cub");
                VSIUnlink("/vsimem/out.cbw");
            }
        }

        GDALClose(hSrcDS);
    }

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/test.tar");
    return 0;
}