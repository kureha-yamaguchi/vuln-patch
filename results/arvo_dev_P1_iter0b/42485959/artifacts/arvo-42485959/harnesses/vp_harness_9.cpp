/******************************************************************************
 * Sibling-bug harness for the ISIS3 / CPLJsonObject root cause.
 *
 * Root cause (from crash report): the ISIS3 driver's label-building code path
 * recurses through CPLJsonObject construction / operator[] / insert / add /
 * BuildLabel, and the recursion/allocation depth is governed by attacker
 * controlled label structure.  The reported crash is a stack-related ASan
 * fault reached through the plain GDALOpen -> GDALTranslate path.
 *
 * To add NEW evidence we DO NOT repeat the GDALTranslate path.  Instead we:
 *   1) keep the reference harness's exact bytes->API mapping (vsimem tar,
 *      "/vsitar//vsimem/test.tar/in" opened as a dataset) so the recorded
 *      PoC remains a valid seed;
 *   2) diverge by driving the SAME parsed ISIS3 state through DIFFERENT entry
 *      points into the touched region: the CreateCopy path (which exercises
 *      ISIS3Dataset::BuildLabel -> CPLJsonObject insert/add/operator[]), plus
 *      a re-open round-trip, which the generic translate harness does not do;
 *   3) add tagged [oracle] metamorphic checks on label round-tripping that no
 *      sanitizer performs.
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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *buf, size_t len)
{
    // ---- same bytes->API mapping as the reference harness ----
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(buf)), len, FALSE);
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Keep output small so we don't OOM / time out.
    CPLSetConfigOption("GDAL_CACHEMAX", "16");

    GDALDatasetH hSrcDS = GDALOpen("/vsitar//vsimem/test.tar/in", GA_ReadOnly);

    if (hSrcDS != nullptr)
    {
        GDALDataset* poSrcDS = reinterpret_cast<GDALDataset*>(hSrcDS);

        // Only exercise the heavy ISIS3 label machinery on small rasters,
        // to keep the fuzzer responsive.
        const int nBands = poSrcDS->GetRasterCount();
        const int nX = poSrcDS->GetRasterXSize();
        const int nY = poSrcDS->GetRasterYSize();

        const bool bSmall = (nBands >= 0 && nBands <= 8 &&
                             nX > 0 && nX <= 256 &&
                             nY > 0 && nY <= 256);

        if (bSmall)
        {
            // ---- DIVERGENT ENTRY POINT #1 ----
            // Drive the parsed source into the ISIS3 CreateCopy path.  This
            // invokes ISIS3Dataset::BuildLabel(), which is the route-in that
            // builds CPLJsonObject trees (operator[], insert, add) -- a
            // different call stack to the GDALTranslate path the original
            // crash was found with.
            GDALDriver* poDrv =
                GetGDALDriverManager()->GetDriverByName("ISIS3");
            if (poDrv != nullptr)
            {
                const char* apszOpts[] = { nullptr };
                GDALDataset* poOut = poDrv->CreateCopy(
                    "/vsimem/out.lbl", poSrcDS,
                    FALSE, const_cast<char**>(apszOpts),
                    nullptr, nullptr);

                if (poOut != nullptr)
                {
                    // ---- ORACLE: round-trip label dimensions ----
                    // Any correct ISIS3 CreateCopy must preserve raster
                    // geometry through its BuildLabel/serialize path.  A
                    // mismatch means the label tree was mis-constructed
                    // (the same object graph the crash walks) even if nothing
                    // crashes.
                    const int oX = poOut->GetRasterXSize();
                    const int oY = poOut->GetRasterYSize();
                    const int oB = poOut->GetRasterCount();
                    if (oX != nX || oY != nY || oB != nBands)
                    {
                        fprintf(stderr,
                            "[oracle:isis3_createcopy_geometry] "
                            "src=%dx%dx%d out=%dx%dx%d\n",
                            nX, nY, nBands, oX, oY, oB);
                        std::abort();
                    }

                    GDALClose(reinterpret_cast<GDALDatasetH>(poOut));

                    // ---- DIVERGENT ENTRY POINT #2 ----
                    // Re-open the freshly written ISIS3 product.  This parses
                    // the label we just serialized back through CPLJsonObject
                    // construction (operator=, add, insert) -- yet another
                    // path into the touched region, re-entrant on the same
                    // attacker-shaped structure.
                    GDALDatasetH hReopen =
                        GDALOpen("/vsimem/out.lbl", GA_ReadOnly);
                    if (hReopen != nullptr)
                    {
                        GDALDataset* poRe =
                            reinterpret_cast<GDALDataset*>(hReopen);

                        // ---- ORACLE: write/read idempotence ----
                        const int rX = poRe->GetRasterXSize();
                        const int rY = poRe->GetRasterYSize();
                        const int rB = poRe->GetRasterCount();
                        if (rX != nX || rY != nY || rB != nBands)
                        {
                            fprintf(stderr,
                                "[oracle:isis3_roundtrip_geometry] "
                                "src=%dx%dx%d reopen=%dx%dx%d\n",
                                nX, nY, nBands, rX, rY, rB);
                            std::abort();
                        }

                        GDALClose(hReopen);
                    }
                }
            }
        }

        GDALClose(hSrcDS);
    }

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/out.lbl");
    VSIUnlink("/vsimem/test.tar");

    return 0;
}