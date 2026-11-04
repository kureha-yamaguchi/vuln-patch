/******************************************************************************
 * Sibling-bug harness for the ISIS3 / CPLJsonObject root cause.
 *
 * Root cause (from the crash report): the ISIS3 driver's label-building /
 * JSON-object machinery (CPLJsonObject ctor/insert/add/operator[]/operator=,
 * ISIS3Dataset::BuildLabel) recurses/allocates proportionally to attacker
 * controlled structure.  The original crash is a fake-stack overflow reached
 * through the generic GDALTranslate path.
 *
 * To add NEW evidence we:
 *   - keep the reference harness's exact bytes->API mapping (vsimem tar,
 *     /vsitar//vsimem/test.tar/in opened as a dataset), so the recorded PoC
 *     remains a valid seed, BUT
 *   - diverge into DIFFERENT entry points of the same region: we re-translate
 *     the ISIS3 label back OUT (CreateCopy into the ISIS3 driver), which drives
 *     ISIS3Dataset::BuildLabel and the CPLJsonObject insert/add/operator[]
 *     machinery along a path the generic -limit_outsize translate flow does not
 *     exercise, and
 *   - add a metamorphic / consistency oracle that no sanitizer performs:
 *     round-tripping the metadata/geotransform through the driver must preserve
 *     core raster geometry.  A mismatch is reported as a tagged oracle abort.
 ******************************************************************************/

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
    // Keep translate output bounded, same spirit as the reference harness.
    CPLSetConfigOption("GDAL_CACHEMAX", "16");
    GDALAllRegister();
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if( size == 0 )
        return 0;

    // --- Keep the reference bytes->API mapping: feed raw (data,size) into a
    //     vsimem tar, open the "in" member as a source dataset. ------------
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        static_cast<vsi_l_offset>(size), FALSE );
    if( fp )
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hSrcDS =
        GDALOpenEx( "/vsitar//vsimem/test.tar/in", GDAL_OF_RASTER,
                    nullptr, nullptr, nullptr );

    if( hSrcDS != nullptr )
    {
        const int nBands = GDALGetRasterCount(hSrcDS);
        const int nXSize = GDALGetRasterXSize(hSrcDS);
        const int nYSize = GDALGetRasterYSize(hSrcDS);

        // Guard against pathological sizes so the CreateCopy itself does not
        // allocate huge buffers; we only care about label/JSON-object machinery.
        const bool bSane = (nBands >= 0 && nBands <= 16 &&
                            nXSize >= 0 && nXSize <= 4096 &&
                            nYSize >= 0 && nYSize <= 4096 &&
                            (static_cast<vsi_l_offset>(nXSize) * nYSize) <= 1000000);

        // Capture source geometry for the metamorphic oracle.
        double adfSrcGT[6];
        const int bSrcHasGT =
            (GDALGetGeoTransform(hSrcDS, adfSrcGT) == CE_None);

        GDALDriverH hISIS3 = GDALGetDriverByName("ISIS3");

        if( hISIS3 != nullptr && bSane )
        {
            // -----------------------------------------------------------------
            // DIVERGE: drive ISIS3Dataset::BuildLabel + CPLJsonObject
            // insert/add/operator[]/operator= via CreateCopy, a route the
            // generic translate harness does not take.
            // -----------------------------------------------------------------
            char** papszCreateOpts = nullptr;
            // Exercise the external-label / detached-label code paths which
            // build more JSON-object structure.
            papszCreateOpts = CSLSetNameValue(papszCreateOpts, "DATA_LOCATION", "EXTERNAL");

            GDALDatasetH hOutDS = GDALCreateCopy(
                hISIS3, "/vsimem/out.lbl", hSrcDS,
                FALSE, papszCreateOpts, nullptr, nullptr );

            CSLDestroy(papszCreateOpts);

            if( hOutDS != nullptr )
            {
                // Force label flush / finalisation (BuildLabel) on close.
                const int nOutBands = GDALGetRasterCount(hOutDS);
                const int nOutX = GDALGetRasterXSize(hOutDS);
                const int nOutY = GDALGetRasterYSize(hOutDS);

                double adfOutGT[6];
                const int bOutHasGT =
                    (GDALGetGeoTransform(hOutDS, adfOutGT) == CE_None);

                // ---- Metamorphic / consistency oracle --------------------
                // Any correct CreateCopy of raster geometry must preserve the
                // band count and the raster dimensions.  No sanitizer checks
                // this; a mismatch means BuildLabel / the JSON object model
                // corrupted the dataset description.
                if( nOutBands != nBands )
                {
                    fprintf(stderr,
                        "[oracle:isis3-bandcount] CreateCopy changed band count "
                        "%d -> %d\n", nBands, nOutBands);
                    GDALClose(hOutDS);
                    GDALClose(hSrcDS);
                    CPLPopErrorHandler();
                    std::abort();
                }
                if( nOutX != nXSize || nOutY != nYSize )
                {
                    fprintf(stderr,
                        "[oracle:isis3-dims] CreateCopy changed dimensions "
                        "%dx%d -> %dx%d\n", nXSize, nYSize, nOutX, nOutY);
                    GDALClose(hOutDS);
                    GDALClose(hSrcDS);
                    CPLPopErrorHandler();
                    std::abort();
                }

                // Geotransform round-trip: if both report one, the pixel size
                // must survive the label build/parse round trip.
                if( bSrcHasGT && bOutHasGT )
                {
                    for( int i = 0; i < 6; ++i )
                    {
                        const double a = adfSrcGT[i];
                        const double b = adfOutGT[i];
                        const double diff = (a > b) ? (a - b) : (b - a);
                        const double scale =
                            (a < 0 ? -a : a) + (b < 0 ? -b : b) + 1.0;
                        // Generous tolerance: we only flag gross corruption,
                        // not formatting precision loss.
                        if( diff > 1e-3 * scale && diff > 1e-6 )
                        {
                            fprintf(stderr,
                                "[oracle:isis3-geotransform] GT[%d] disagreed "
                                "src=%.17g out=%.17g\n", i, a, b);
                            GDALClose(hOutDS);
                            GDALClose(hSrcDS);
                            CPLPopErrorHandler();
                            std::abort();
                        }
                    }
                }

                GDALClose(hOutDS);

                // Re-open the produced ISIS3 label: this drives the ISIS3
                // open/parse path (CPLJsonObject operator[]/add) a second time,
                // a re-entrant use of the same JSON object machinery.
                GDALDatasetH hReopen =
                    GDALOpenEx("/vsimem/out.lbl", GDAL_OF_RASTER,
                               nullptr, nullptr, nullptr);
                if( hReopen != nullptr )
                {
                    const int nReBands = GDALGetRasterCount(hReopen);
                    if( nReBands != nBands )
                    {
                        fprintf(stderr,
                            "[oracle:isis3-reopen-bandcount] reopened label "
                            "band count %d != %d\n", nReBands, nBands);
                        GDALClose(hReopen);
                        GDALClose(hSrcDS);
                        CPLPopErrorHandler();
                        std::abort();
                    }
                    GDALClose(hReopen);
                }
            }
        }

        GDALClose(hSrcDS);
    }

    CPLPopErrorHandler();

    // Clean up vsimem artifacts to keep the fuzzer state bounded.
    VSIUnlink("/vsimem/out.lbl");
    VSIUnlink("/vsimem/out.cub");
    VSIUnlink("/vsimem/test.tar");

    return 0;
}