/******************************************************************************
 * Sibling-bug harness for the ISIS3 / CPLJsonObject root cause.
 *
 * Root cause (from crash report): the ISIS3 driver builds an in-memory JSON
 * label tree through CPLJsonObject's recursive constructors / operator[] /
 * insert / add / BuildLabel.  The reported fault is a deep recursion /
 * fake-stack overflow reached while constructing those objects.  The original
 * crash was found by *opening* the ISIS3 dataset (GDALOpen -> label parse).
 *
 * The already-covered path drives the PoC through GDALTranslate on the plain
 * "/vsitar//vsimem/test.tar/in" source.  To add evidence we route the SAME
 * input shape through a DIFFERENT entry sequence into the same region:
 *
 *   1. GDALOpen the ISIS3 file (parses label -> CPLJsonObject tree), then
 *   2. drive GDALTranslate with ISIS3 as the OUTPUT driver, which exercises
 *      ISIS3Dataset::BuildLabel() / operator[] / insert / add on the
 *      round-tripped tree -- a code region no existing target reaches.
 *   3. Re-open the just-created ISIS3 output and compare core geometry with
 *      the source via a metamorphic oracle: a correct label round-trip must
 *      preserve raster dimensions and band count.
 *
 * This gives a distinct stack-to-fault (write/build side instead of parse
 * side) and an oracle that fires where no sanitizer does.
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

static void CleanupVSI()
{
    VSIUnlink("/vsimem/sib.tar");
    VSIUnlink("/vsimem/out.lbl");
    VSIUnlink("/vsimem/out.cub");
    VSIUnlink("/vsimem/out2.lbl");
    VSIUnlink("/vsimem/out2.cub");
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // Keep the reference harness' bytes->API mapping: the whole buffer is the
    // tar archive placed in /vsimem, exactly as the PoC expects.
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/sib.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)), size, FALSE);
    if (fp == nullptr)
        return 0;
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // ---- Step 1: open the ISIS3 (or whatever) source: parses label tree ----
    GDALDatasetH hSrcDS = GDALOpen("/vsitar//vsimem/sib.tar/in", GA_ReadOnly);
    if (hSrcDS == nullptr)
    {
        CPLPopErrorHandler();
        CleanupVSI();
        return 0;
    }

    int nSrcX = GDALGetRasterXSize(hSrcDS);
    int nSrcY = GDALGetRasterYSize(hSrcDS);
    int nSrcBands = GDALGetRasterCount(hSrcDS);

    // Guard against runaway output allocations; only attempt the write path
    // for modestly-sized rasters (the label-build region doesn't need big data).
    bool bTrySmall = (nSrcBands > 0 && nSrcBands <= 16 &&
                      nSrcX > 0 && nSrcX <= 4096 &&
                      nSrcY > 0 && nSrcY <= 4096 &&
                      (int64_t)nSrcX * nSrcY * nSrcBands <= 1000000);

    // ---- Step 2: drive GDALTranslate into the ISIS3 WRITE path -------------
    // This exercises ISIS3Dataset::BuildLabel() / CPLJsonObject operator[],
    // insert, add, operator= on the constructed tree -- the uncovered region.
    if (bTrySmall)
    {
        char** papszArgv = nullptr;
        papszArgv = CSLAddString(papszArgv, "-of");
        papszArgv = CSLAddString(papszArgv, "ISIS3");
        papszArgv = CSLAddString(papszArgv, "-limit_outsize");
        papszArgv = CSLAddString(papszArgv, "1000000");

        GDALTranslateOptions* psOptions =
            GDALTranslateOptionsNew(papszArgv, nullptr);
        if (psOptions)
        {
            int bUsageError = FALSE;
            GDALDatasetH hOutDS = GDALTranslate(
                "/vsimem/out.lbl", hSrcDS, psOptions, &bUsageError);

            if (hOutDS != nullptr)
            {
                int nOutX = GDALGetRasterXSize(hOutDS);
                int nOutY = GDALGetRasterYSize(hOutDS);
                int nOutBands = GDALGetRasterCount(hOutDS);

                // ---- Metamorphic oracle: label round-trip must preserve
                //      core raster geometry.  Any correct ISIS3 writer that
                //      copies the source as-is must not silently drop or
                //      resize dimensions / bands.  (No translate options were
                //      given that change geometry.)
                if (nOutX != nSrcX || nOutY != nSrcY || nOutBands != nSrcBands)
                {
                    fprintf(stderr,
                        "[oracle:isis3-label-roundtrip] geometry changed: "
                        "src=%dx%dx%d out=%dx%dx%d\n",
                        nSrcX, nSrcY, nSrcBands, nOutX, nOutY, nOutBands);
                    std::abort();
                }

                GDALClose(hOutDS);

                // ---- Step 3: re-open the produced ISIS3 output, forcing a
                //      fresh parse of the label tree we just built.  This is a
                //      second, distinct construction path into CPLJsonObject.
                GDALDatasetH hReopen =
                    GDALOpen("/vsimem/out.lbl", GA_ReadOnly);
                if (hReopen != nullptr)
                {
                    int nR_X = GDALGetRasterXSize(hReopen);
                    int nR_Y = GDALGetRasterYSize(hReopen);
                    int nR_B = GDALGetRasterCount(hReopen);

                    // Idempotence of the write/read cycle on geometry.
                    if (nR_X != nSrcX || nR_Y != nSrcY || nR_B != nSrcBands)
                    {
                        fprintf(stderr,
                            "[oracle:isis3-reparse] geometry not stable after "
                            "reparse: src=%dx%dx%d reopen=%dx%dx%d\n",
                            nSrcX, nSrcY, nSrcBands, nR_X, nR_Y, nR_B);
                        std::abort();
                    }

                    // ---- Second write pass from the reopened dataset: drives
                    //      BuildLabel again on a tree derived from our own
                    //      output, re-entrant exercise of the same region.
                    char** papszArgv2 = nullptr;
                    papszArgv2 = CSLAddString(papszArgv2, "-of");
                    papszArgv2 = CSLAddString(papszArgv2, "ISIS3");
                    papszArgv2 = CSLAddString(papszArgv2, "-limit_outsize");
                    papszArgv2 = CSLAddString(papszArgv2, "1000000");
                    GDALTranslateOptions* psOptions2 =
                        GDALTranslateOptionsNew(papszArgv2, nullptr);
                    if (psOptions2)
                    {
                        GDALDatasetH hOut2 = GDALTranslate(
                            "/vsimem/out2.lbl", hReopen, psOptions2, nullptr);
                        if (hOut2 != nullptr)
                        {
                            int n2X = GDALGetRasterXSize(hOut2);
                            int n2Y = GDALGetRasterYSize(hOut2);
                            int n2B = GDALGetRasterCount(hOut2);
                            if (n2X != nSrcX || n2Y != nSrcY ||
                                n2B != nSrcBands)
                            {
                                fprintf(stderr,
                                    "[oracle:isis3-double-roundtrip] geometry "
                                    "drift on second write: src=%dx%dx%d "
                                    "out2=%dx%dx%d\n",
                                    nSrcX, nSrcY, nSrcBands, n2X, n2Y, n2B);
                                std::abort();
                            }
                            GDALClose(hOut2);
                        }
                        GDALTranslateOptionsFree(psOptions2);
                    }
                    CSLDestroy(papszArgv2);

                    GDALClose(hReopen);
                }
            }
            GDALTranslateOptionsFree(psOptions);
        }
        CSLDestroy(papszArgv);
    }

    GDALClose(hSrcDS);

    CPLPopErrorHandler();
    CleanupVSI();
    return 0;
}