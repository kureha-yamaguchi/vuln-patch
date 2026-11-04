/******************************************************************************
 * Sibling-bug harness for the ISIS3 driver CPLJsonObject root cause.
 *
 * The original crash sits in the ISIS3 driver's JSON-label machinery, reached
 * when a /vsitar/ container holding an ISIS3-shaped "in" file is opened and the
 * driver builds / rewrites its label (CPLJsonObject tree construction).
 *
 * The reference target drives the same input through GDALTranslate generically.
 * This harness diverges: it routes the SAME input shape (a /vsimem tar) into
 * the ISIS3 driver through a DIFFERENT call sequence -- it opens the dataset,
 * then re-translates it to the ISIS3 *output* format, which forces
 * ISIS3Dataset::BuildLabel() (a route-in listed as uncovered) and the
 * operator[]/insert/add CPLJsonObject paths that construct the label tree.
 *
 * It also adds a metamorphic oracle: GDALOpen on the same bytes must be
 * deterministic across two independent opens (same raster geometry). A mismatch
 * reported via [oracle:isis3-open-determinism] indicates state leakage in the
 * label-building path that no sanitizer would flag.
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
    GDALAllRegister();
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // Keep the reference harness's bytes-to-API mapping: the whole input is a
    // /vsitar/ container exposed through /vsimem (no length prefix, no re-encode).
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        size, FALSE);
    if( fp != nullptr )
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    const char* pszSrc = "/vsitar//vsimem/test.tar/in";

    // --- First open (anchors the ISIS3 open / label-read path) ---
    GDALDatasetH hSrc1 = GDALOpen(pszSrc, GA_ReadOnly);

    if( hSrc1 != nullptr )
    {
        GDALDataset* poSrc1 = reinterpret_cast<GDALDataset*>(hSrc1);
        const int nBands1 = poSrc1->GetRasterCount();
        const int nXS1    = poSrc1->GetRasterXSize();
        const int nYS1    = poSrc1->GetRasterYSize();

        // Guard against absurdly large rasters before attempting a translate.
        const double dfPixels =
            static_cast<double>(nXS1) * static_cast<double>(nYS1);
        const bool bSmallEnough =
            nBands1 >= 0 && nXS1 > 0 && nYS1 > 0 &&
            nBands1 <= 32 && dfPixels <= 1000000.0;

        // --- Metamorphic / determinism oracle: a second independent open of
        //     the same immutable bytes must report identical raster geometry.
        //     The ISIS3 driver's CPLJsonObject label tree is rebuilt on open;
        //     a divergence here reveals leaked/global state no sanitizer sees.
        GDALDatasetH hSrc2 = GDALOpen(pszSrc, GA_ReadOnly);
        if( hSrc2 != nullptr )
        {
            GDALDataset* poSrc2 = reinterpret_cast<GDALDataset*>(hSrc2);
            const int nBands2 = poSrc2->GetRasterCount();
            const int nXS2    = poSrc2->GetRasterXSize();
            const int nYS2    = poSrc2->GetRasterYSize();
            if( nBands1 != nBands2 || nXS1 != nXS2 || nYS1 != nYS2 )
            {
                fprintf(stderr,
                        "[oracle:isis3-open-determinism] geometry differs "
                        "between two opens of identical bytes: "
                        "(%d,%d,%d) vs (%d,%d,%d)\n",
                        nBands1, nXS1, nYS1, nBands2, nXS2, nYS2);
                std::abort();
            }
            GDALClose(hSrc2);
        }

        // --- Divergent call path: translate INTO the ISIS3 format. This drives
        //     ISIS3Dataset::BuildLabel() and the CPLJsonObject operator[]/
        //     insert/add construction tree -- route-ins the existing targets
        //     never exercise.
        if( bSmallEnough )
        {
            char** papszArgv = nullptr;
            papszArgv = CSLAddString(papszArgv, "-of");
            papszArgv = CSLAddString(papszArgv, "ISIS3");
            papszArgv = CSLAddString(papszArgv, "-limit_outsize");
            papszArgv = CSLAddString(papszArgv, "1000000");

            GDALTranslateOptions* psOptions =
                GDALTranslateOptionsNew(papszArgv, nullptr);
            if( psOptions != nullptr )
            {
                int bUsageError = FALSE;
                GDALDatasetH hOut = GDALTranslate(
                    "/vsimem/out.lbl", hSrc1, psOptions, &bUsageError);
                if( hOut != nullptr )
                {
                    // Re-open the freshly written ISIS3 product. This forces a
                    // second pass through the label parser on data our own
                    // BuildLabel() just emitted -- a round-trip through the
                    // same CPLJsonObject code with driver-generated input.
                    GDALClose(hOut);

                    GDALDatasetH hReopen =
                        GDALOpen("/vsimem/out.lbl", GA_ReadOnly);
                    if( hReopen != nullptr )
                    {
                        GDALDataset* poReopen =
                            reinterpret_cast<GDALDataset*>(hReopen);
                        (void)poReopen->GetRasterCount();
                        (void)poReopen->GetRasterXSize();
                        (void)poReopen->GetRasterYSize();
                        GDALClose(hReopen);
                    }
                }
                GDALTranslateOptionsFree(psOptions);
            }
            CSLDestroy(papszArgv);
        }

        GDALClose(hSrc1);
    }

    CPLPopErrorHandler();

    // Clean up the vsimem artefacts so repeated iterations stay independent.
    VSIUnlink("/vsimem/out.lbl");
    VSIUnlink("/vsimem/out.cub");
    VSIUnlink("/vsimem/test.tar");

    return 0;
}