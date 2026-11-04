/******************************************************************************
 * Variant-analysis harness for the ISIS3 / CPLJsonObject root cause.
 *
 * Root cause (from the crash report): the ISIS3 driver's label handling
 * (CPLJsonObject tree -> ISIS3Dataset::BuildLabel) is reached during ISIS3
 * dataset open AND during ISIS3 *creation* (write path). The original crash
 * was a fake-stack / deep-recursion blow-up while building the JSON-ish label
 * tree. The reference harness only ever does GDALOpen + GDALTranslate, which
 * drives one entry path. Here we ANCHOR on the same bytes-to-API mapping
 * (memory tar in /vsimem, GDALOpen "/vsitar//vsimem/test.tar/in") so the
 * recorded PoC remains a valid seed, but FIRST we EXPLORE other entry points
 * into the same region before the anchoring open:
 *
 *   - force the ISIS3 driver to CREATECOPY (the write path -> BuildLabel,
 *     operator[], insert, add on CPLJsonObject, which the open path doesn't
 *     exercise the same way),
 *   - round-trip the label through write + re-open and add a metamorphic
 *     oracle on raster geometry that no sanitizer performs.
 *
 * This diverges from the already-walked GDALTranslate path and adds a tagged
 * oracle, so it adds evidence rather than re-finding the known assert.
 ******************************************************************************/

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
    // Keep potential recursion / allocation inside the ISIS3 label builder
    // bounded enough to actually reach the region instead of OOMing first.
    CPLSetConfigOption("GDAL_MAX_DATASET_POOL_SIZE", "10");
    GDALAllRegister();
    return 0;
}

static void CleanupVsimem()
{
    VSIUnlink("/vsimem/test.tar");
    VSIUnlink("/vsimem/out.lbl");
    VSIUnlink("/vsimem/out.cub");
    VSIUnlink("/vsimem/out2.lbl");
    VSIUnlink("/vsimem/out2.cub");
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // ---- ANCHOR mapping: identical bytes-to-API as the reference harness ----
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        size, FALSE);
    if (fp)
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // ---- EXPLORE BEFORE ANCHOR -------------------------------------------
    // Open the inner member the same way the reference harness does, but then
    // drive it through the ISIS3 *write* path (CreateCopy), which routes the
    // same parsed state through ISIS3Dataset::BuildLabel / CPLJsonObject
    // insert/add/operator[]/operator= -- entry points the GDALTranslate path
    // does not exercise. This changes the stack to the fault.
    GDALDatasetH hSrcDS = GDALOpen("/vsitar//vsimem/test.tar/in", GA_ReadOnly);

    if (hSrcDS != nullptr)
    {
        GDALDataset* poSrcDS = reinterpret_cast<GDALDataset*>(hSrcDS);

        // Clamp to sane dimensions so we actually reach the label builder
        // rather than dying in raster allocation.
        const int nBands  = poSrcDS->GetRasterCount();
        const int nXSize  = poSrcDS->GetRasterXSize();
        const int nYSize  = poSrcDS->GetRasterYSize();

        const bool bReasonable =
            nBands  > 0 && nBands  <= 8 &&
            nXSize  > 0 && nXSize  <= 2048 &&
            nYSize  > 0 && nYSize  <= 2048;

        GDALDriverH hISIS3 = GDALGetDriverByName("ISIS3");

        if (bReasonable && hISIS3 != nullptr)
        {
            // Drive the ISIS3 creation / label-build path.
            char** papszCO = nullptr;
            // Exercise different label layouts to vary the JSON tree shape.
            papszCO = CSLAddString(papszCO, "DATA_LOCATION=LABEL");

            GDALDatasetH hOutDS = GDALCreateCopy(
                hISIS3, "/vsimem/out.lbl", hSrcDS,
                FALSE, papszCO, nullptr, nullptr);

            if (hOutDS != nullptr)
            {
                GDALClose(hOutDS);

                // ---- METAMORPHIC ORACLE ----------------------------------
                // Re-open what we just wrote; a correct ISIS3 write/read round
                // trip must preserve raster geometry (band count and size).
                // This catches a label builder that silently corrupts the
                // dimensions it writes -- a wrong-output bug no sanitizer sees.
                GDALDatasetH hReopen = GDALOpen("/vsimem/out.lbl", GA_ReadOnly);
                if (hReopen != nullptr)
                {
                    GDALDataset* poRe = reinterpret_cast<GDALDataset*>(hReopen);
                    const int rBands = poRe->GetRasterCount();
                    const int rX     = poRe->GetRasterXSize();
                    const int rY     = poRe->GetRasterYSize();

                    if (rBands != nBands || rX != nXSize || rY != nYSize)
                    {
                        fprintf(stderr,
                            "[oracle:isis3-roundtrip-geometry] "
                            "wrote (%d bands, %dx%d) but re-read "
                            "(%d bands, %dx%d)\n",
                            nBands, nXSize, nYSize, rBands, rX, rY);
                        std::abort();
                    }

                    // Idempotence probe: a second create-copy of the re-opened
                    // dataset must again agree on geometry. This re-enters the
                    // label builder (operator=, insert, add) a second time,
                    // i.e. re-entrant use of the same region.
                    GDALDatasetH hOut2 = GDALCreateCopy(
                        hISIS3, "/vsimem/out2.lbl", hReopen,
                        FALSE, nullptr, nullptr, nullptr);
                    if (hOut2 != nullptr)
                    {
                        GDALClose(hOut2);
                        GDALDatasetH hRe2 = GDALOpen("/vsimem/out2.lbl",
                                                     GA_ReadOnly);
                        if (hRe2 != nullptr)
                        {
                            GDALDataset* poRe2 =
                                reinterpret_cast<GDALDataset*>(hRe2);
                            if (poRe2->GetRasterCount() != rBands ||
                                poRe2->GetRasterXSize() != rX ||
                                poRe2->GetRasterYSize() != rY)
                            {
                                fprintf(stderr,
                                    "[oracle:isis3-roundtrip-idempotent] "
                                    "second round trip changed geometry: "
                                    "(%d,%dx%d) -> (%d,%dx%d)\n",
                                    rBands, rX, rY,
                                    poRe2->GetRasterCount(),
                                    poRe2->GetRasterXSize(),
                                    poRe2->GetRasterYSize());
                                std::abort();
                            }
                            GDALClose(hRe2);
                        }
                    }

                    GDALClose(hReopen);
                }
            }

            CSLDestroy(papszCO);
        }

        // ---- ANCHOR: finally drive the ORIGINAL open/translate path -------
        // Same source dataset, now through GDALTranslate, keeping the recorded
        // PoC's reachability into CPLJsonObject / BuildLabel intact.
        {
            char** papszArgv = nullptr;
            papszArgv = CSLAddString(papszArgv, "-limit_outsize");
            papszArgv = CSLAddString(papszArgv, "1000000");
            papszArgv = CSLAddString(papszArgv, "-of");
            papszArgv = CSLAddString(papszArgv, "ISIS3");

            GDALTranslateOptions* psOptions =
                GDALTranslateOptionsNew(papszArgv, nullptr);
            if (psOptions)
            {
                GDALDatasetH hTr = GDALTranslate(
                    "/vsimem/out.cub", hSrcDS, psOptions, nullptr);
                if (hTr != nullptr)
                    GDALClose(hTr);
                GDALTranslateOptionsFree(psOptions);
            }
            CSLDestroy(papszArgv);
        }

        GDALClose(hSrcDS);
    }

    CPLPopErrorHandler();
    CleanupVsimem();
    return 0;
}