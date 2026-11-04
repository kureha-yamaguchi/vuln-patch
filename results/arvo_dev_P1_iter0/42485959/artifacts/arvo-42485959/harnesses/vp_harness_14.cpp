/******************************************************************************
 * Sibling-bug harness for the ISIS3 / CPLJsonObject root cause.
 *
 * The recorded crash sits in the ISIS3 driver's JSON-handling helpers,
 * reached when the driver is asked to WRITE (translate into) ISIS3 format,
 * which drives ISIS3Dataset::BuildLabel() and the CPLJsonObject tree
 * (operator[], insert, add, operator=).  The original reference harness only
 * ever OPENS "/vsitar//vsimem/test.tar/in" and translates it with a generic,
 * defaulted set of options -- it never forces the ISIS3 *creation* path and
 * never round-trips.  We keep the exact bytes->vsimem->tar mapping of the
 * reference harness (so the recorded PoC stays a valid seed), but diverge by:
 *
 *   1) forcing the output driver to ISIS3 (-of ISIS3), which pushes the
 *      parsed source dataset through BuildLabel() + the CPLJsonObject graph
 *      -- a call path the generic harness never takes;
 *   2) re-opening the produced ISIS3 file and translating it AGAIN to ISIS3,
 *      exercising operator=/insert/add on an already-populated label tree
 *      (re-entrant use of the touched region);
 *   3) a metamorphic oracle: raster geometry (band count / X / Y size) must
 *      be preserved across a straight ISIS3 copy.  A correct BuildLabel /
 *      label round-trip cannot silently change the raster shape; if it does
 *      we report it where no sanitizer would.
 ****************************************************************************/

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

static GDALDatasetH TranslateToISIS3(GDALDatasetH hSrc, const char* pszDst)
{
    char** papszArgv = NULL;
    // Keep the generic output-size cap the original harness relied on.
    papszArgv = CSLAddString(papszArgv, "-limit_outsize");
    papszArgv = CSLAddString(papszArgv, "1000000");
    // Force the ISIS3 creation path -> ISIS3Dataset::BuildLabel() ->
    // CPLJsonObject operator[]/insert/add/operator=.
    papszArgv = CSLAddString(papszArgv, "-of");
    papszArgv = CSLAddString(papszArgv, "ISIS3");

    GDALTranslateOptions* psOptions =
        GDALTranslateOptionsNew(papszArgv, NULL);
    GDALDatasetH hOut = NULL;
    if( psOptions )
    {
        int bUsageError = FALSE;
        hOut = GDALTranslate(pszDst, hSrc, psOptions, &bUsageError);
        GDALTranslateOptionsFree(psOptions);
    }
    CSLDestroy(papszArgv);
    return hOut;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // Same bytes->API mapping as the reference harness: the raw buffer is a
    // (FUZZER_FRIENDLY) tar, member "in" is the source dataset.
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        size, FALSE);
    if( fp )
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hSrcDS =
        GDALOpen("/vsitar//vsimem/test.tar/in", GA_ReadOnly);

    if( hSrcDS != NULL )
    {
        GDALDataset* poSrc = reinterpret_cast<GDALDataset*>(hSrcDS);
        const int nBands = poSrc->GetRasterCount();
        const int nXSize = poSrc->GetRasterXSize();
        const int nYSize = poSrc->GetRasterYSize();

        // Bound the amount of work: ISIS3 write touches BuildLabel regardless
        // of size, but giant rasters just waste time.
        const long long nPix = static_cast<long long>(nXSize) * nYSize;
        if( nBands >= 0 && nPix >= 0 && nPix <= 4LL * 1024 * 1024 )
        {
            // ---- First ISIS3 translate: drives BuildLabel() + JSON tree ----
            GDALDatasetH hOut1 =
                TranslateToISIS3(hSrcDS, "/vsimem/out1.lbl");

            if( hOut1 != NULL )
            {
                GDALDataset* poOut1 =
                    reinterpret_cast<GDALDataset*>(hOut1);
                const int nB1 = poOut1->GetRasterCount();
                const int nX1 = poOut1->GetRasterXSize();
                const int nY1 = poOut1->GetRasterYSize();

                // Oracle: a straight copy to ISIS3 must preserve the raster
                // geometry.  BuildLabel()/CPLJsonObject rewrites metadata but
                // must never silently resize the raster.  No sanitizer checks
                // this invariant.
                if( nB1 != nBands || nX1 != nXSize || nY1 != nYSize )
                {
                    fprintf(stderr,
                        "[oracle:isis3-geometry] translate to ISIS3 changed "
                        "raster shape: bands %d->%d, X %d->%d, Y %d->%d\n",
                        nBands, nB1, nXSize, nX1, nYSize, nY1);
                    std::abort();
                }

                // ---- Re-entrant use: translate the produced ISIS3 again, so
                // operator=/insert/add run against an already-built label. ----
                GDALClose(hOut1);

                GDALDatasetH hReopen =
                    GDALOpen("/vsimem/out1.lbl", GA_ReadOnly);
                if( hReopen != NULL )
                {
                    GDALDataset* poRe =
                        reinterpret_cast<GDALDataset*>(hReopen);
                    const int nB2 = poRe->GetRasterCount();
                    const int nX2 = poRe->GetRasterXSize();
                    const int nY2 = poRe->GetRasterYSize();

                    // Oracle: reopening the written ISIS3 must round-trip the
                    // geometry too.
                    if( nB2 != nBands || nX2 != nXSize || nY2 != nYSize )
                    {
                        fprintf(stderr,
                            "[oracle:isis3-roundtrip] reopened ISIS3 raster "
                            "shape differs from source: bands %d->%d, "
                            "X %d->%d, Y %d->%d\n",
                            nBands, nB2, nXSize, nX2, nYSize, nY2);
                        std::abort();
                    }

                    GDALDatasetH hOut2 =
                        TranslateToISIS3(hReopen, "/vsimem/out2.lbl");
                    if( hOut2 != NULL )
                        GDALClose(hOut2);

                    GDALClose(hReopen);
                }
            }
        }

        GDALClose(hSrcDS);
    }

    CPLPopErrorHandler();

    // Clean up the vsimem artefacts so repeated runs don't accumulate state.
    VSIUnlink("/vsimem/out1.lbl");
    VSIUnlink("/vsimem/out1.cub");
    VSIUnlink("/vsimem/out2.lbl");
    VSIUnlink("/vsimem/out2.cub");
    VSIUnlink("/vsimem/test.tar");

    return 0;
}