/******************************************************************************
 * Sibling-bug harness for ISIS3 / CPLJsonObject root cause.
 *
 * Root cause: the ISIS3 driver builds large nested CPLJsonObject label trees
 * via operator[], insert(), add() and ISIS3Dataset::BuildLabel(). Deeply
 * nested / recursively structured label state drives unbounded recursion and
 * large stack frames through those JSON-tree route-in functions. The original
 * crash surfaced inside CPLJsonObject construction reached from GDALOpen of an
 * ISIS3 label.
 *
 * This harness keeps the reference harness's bytes->API mapping (raw bytes
 * become a /vsimem tar member opened by GDALOpen), but EXPLORES the region
 * differently:
 *   1) It first drives the ISIS3 label through the WRITE / BuildLabel path by
 *      using GDALTranslate to an ISIS3 output (CreateCopy -> BuildLabel), a
 *      call sequence the reference generic harness does not make, so the JSON
 *      tree route-in functions (operator[], insert, add, BuildLabel) are
 *      exercised along a DIFFERENT stack than the read-time construction.
 *   2) Then it re-opens and re-translates, probing re-entrant use of the same
 *      parsed state.
 *   3) It carries a tagged metamorphic oracle: translating an ISIS3 source to
 *      ISIS3 and back must preserve raster geometry (X/Y size, band count).
 *      A disagreement that no sanitizer would catch is reported as
 *      [oracle:isis3_roundtrip_geom].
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

static GDALDatasetH OpenTarMember(const char* name)
{
    CPLString osPath;
    osPath.Printf("/vsitar//vsimem/test.tar/%s", name);
    return GDALOpen(osPath.c_str(), GA_ReadOnly);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // Keep the reference harness's bytes->API mapping EXACTLY: raw bytes become
    // the backing store of a /vsimem tar that GDAL opens virtually.
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)), size, FALSE);
    if (fp)
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // ---- EXPLORE BEFORE ANCHOR ----------------------------------------
    // Open the ISIS3 'in' member. On the vulnerable build this read-time
    // construction is the already-known path; we deliberately route the parsed
    // state through the ISIS3 WRITE path (BuildLabel) instead, which the
    // reference generic harness never does.
    GDALDatasetH hSrcDS = OpenTarMember("in");

    if (hSrcDS != nullptr)
    {
        int nXSize = GDALGetRasterXSize(hSrcDS);
        int nYSize = GDALGetRasterYSize(hSrcDS);
        int nBands = GDALGetRasterCount(hSrcDS);

        // Guard against pathological geometries so we don't just run out of
        // memory in the writer; we care about the label-tree code, not pixels.
        bool bReasonable = (nXSize > 0 && nXSize <= 4096 &&
                            nYSize > 0 && nYSize <= 4096 &&
                            nBands >= 0 && nBands <= 64);

        if (bReasonable)
        {
            // Build a GDALTranslate into ISIS3 format. CreateCopy of the ISIS3
            // driver invokes ISIS3Dataset::BuildLabel(), which constructs the
            // CPLJsonObject tree (operator[], insert, add) along a stack that
            // differs from the read-time construction in the known crash.
            const char* apszArgv[] = {
                "-limit_outsize", "1000000",
                "-of", "ISIS3",
                nullptr
            };
            char** papszArgv = nullptr;
            for (int i = 0; apszArgv[i] != nullptr; ++i)
                papszArgv = CSLAddString(papszArgv, apszArgv[i]);

            GDALTranslateOptions* psOptions =
                GDALTranslateOptionsNew(papszArgv, nullptr);
            CSLDestroy(papszArgv);

            if (psOptions)
            {
                const char* pszOut = "/vsimem/out_isis3.lbl";
                int bUsageError = FALSE;
                GDALDatasetH hOutDS = GDALTranslate(
                    pszOut, hSrcDS, psOptions, &bUsageError);

                if (hOutDS != nullptr)
                {
                    int oX = GDALGetRasterXSize(hOutDS);
                    int oY = GDALGetRasterYSize(hOutDS);
                    int oB = GDALGetRasterCount(hOutDS);

                    // ---- METAMORPHIC ORACLE --------------------------------
                    // An ISIS3->ISIS3 copy that the library accepted and
                    // completed must preserve raster geometry. Any correct
                    // implementation keeps X/Y size and band count. A mismatch
                    // is a silent correctness bug in the label/geometry
                    // propagation path (BuildLabel region) that no sanitizer
                    // flags.
                    if (oX != nXSize || oY != nYSize || oB != nBands)
                    {
                        fprintf(stderr,
                            "[oracle:isis3_roundtrip_geom] src=%dx%dx%d "
                            "out=%dx%dx%d\n",
                            nXSize, nYSize, nBands, oX, oY, oB);
                        std::abort();
                    }

                    // Re-entrant use: re-open the freshly written ISIS3 label
                    // and translate it a second time, probing repeated label
                    // construction / BuildLabel on produced output.
                    GDALClose(hOutDS);

                    GDALDatasetH hReopen = GDALOpen(pszOut, GA_ReadOnly);
                    if (hReopen != nullptr)
                    {
                        int rX = GDALGetRasterXSize(hReopen);
                        int rY = GDALGetRasterYSize(hReopen);
                        int rB = GDALGetRasterCount(hReopen);

                        if (rX != oX || rY != oY || rB != oB)
                        {
                            fprintf(stderr,
                                "[oracle:isis3_reopen_geom] out=%dx%dx%d "
                                "reopen=%dx%dx%d\n",
                                oX, oY, oB, rX, rY, rB);
                            std::abort();
                        }

                        // Second BuildLabel pass: ISIS3 -> ISIS3 again.
                        char** papszArgv2 = nullptr;
                        papszArgv2 = CSLAddString(papszArgv2, "-limit_outsize");
                        papszArgv2 = CSLAddString(papszArgv2, "1000000");
                        papszArgv2 = CSLAddString(papszArgv2, "-of");
                        papszArgv2 = CSLAddString(papszArgv2, "ISIS3");
                        GDALTranslateOptions* psOptions2 =
                            GDALTranslateOptionsNew(papszArgv2, nullptr);
                        CSLDestroy(papszArgv2);
                        if (psOptions2)
                        {
                            GDALDatasetH hOut2 = GDALTranslate(
                                "/vsimem/out_isis3_2.lbl", hReopen,
                                psOptions2, nullptr);
                            if (hOut2 != nullptr)
                            {
                                int o2X = GDALGetRasterXSize(hOut2);
                                int o2Y = GDALGetRasterYSize(hOut2);
                                int o2B = GDALGetRasterCount(hOut2);
                                // Idempotence of geometry under repeated copy.
                                if (o2X != rX || o2Y != rY || o2B != rB)
                                {
                                    fprintf(stderr,
                                        "[oracle:isis3_idempotent_geom] "
                                        "pass1=%dx%dx%d pass2=%dx%dx%d\n",
                                        rX, rY, rB, o2X, o2Y, o2B);
                                    std::abort();
                                }
                                GDALClose(hOut2);
                            }
                            GDALTranslateOptionsFree(psOptions2);
                        }

                        GDALClose(hReopen);
                    }
                }
                else if (hOutDS == nullptr)
                {
                    // Writer rejected it; nothing to assert.
                }

                GDALTranslateOptionsFree(psOptions);
            }
        }

        GDALClose(hSrcDS);
    }

    CPLPopErrorHandler();

    // Cleanup virtual files.
    VSIUnlink("/vsimem/out_isis3.lbl");
    VSIUnlink("/vsimem/out_isis3.cub");
    VSIUnlink("/vsimem/out_isis3_2.lbl");
    VSIUnlink("/vsimem/out_isis3_2.cub");
    VSIUnlink("/vsimem/test.tar");

    return 0;
}