/******************************************************************************
 * Sibling-bug harness for the ISIS3 driver JSON-object / BuildLabel path.
 *
 * The recorded crash lands inside CPLJsonObject construction reached from the
 * isis3dataset.cpp machinery. The reference harness only ever OPENS the input
 * generically with GDALTranslate. Here we keep the exact same bytes->/vsitar/
 * mapping (so the recorded PoC remains a valid seed), but drive the SAME parsed
 * state through a DIFFERENT entry path: translating TO the ISIS3 format, which
 * forces ISIS3Dataset::BuildLabel() -> operator[]/insert/add/operator= -> the
 * CPLJsonObject constructors named in the crash. We also re-open the produced
 * ISIS3 output (round-trip) and add metamorphic oracles that no sanitizer
 * performs.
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

static void cleanup_vsimem()
{
    VSIUnlink("/vsimem/test.tar");
    VSIUnlink("/vsimem/out.lbl");
    VSIUnlink("/vsimem/out.cub");
    VSIUnlink("/vsimem/out2.lbl");
    VSIUnlink("/vsimem/out2.cub");
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // Same bytes->buffer mapping as the reference harness: feed the raw input
    // as a /vsimem tar so the recorded PoC remains a valid seed.
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)), size, FALSE);
    if (fp == nullptr)
        return 0;
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hSrcDS =
        GDALOpen("/vsitar//vsimem/test.tar/in", GA_ReadOnly);
    if (hSrcDS == nullptr)
    {
        CPLPopErrorHandler();
        cleanup_vsimem();
        return 0;
    }

    GDALDataset* poSrcDS = reinterpret_cast<GDALDataset*>(hSrcDS);

    // Guard against enormous rasters: limit outsize so BuildLabel runs but the
    // raster write stays bounded.
    const int nBands = poSrcDS->GetRasterCount();
    const int nXSize = poSrcDS->GetRasterXSize();
    const int nYSize = poSrcDS->GetRasterYSize();

    // Only drive the ISIS3 write path for modestly-sized sources; the goal is
    // to exercise BuildLabel/JSON object construction, not giant copies.
    bool bSizeOK =
        nBands >= 0 && nBands <= 32 &&
        nXSize >= 0 && nXSize <= 4096 &&
        nYSize >= 0 && nYSize <= 4096 &&
        (static_cast<int64_t>(nXSize) * nYSize) <= (1024 * 1024);

    if (bSizeOK)
    {
        // Build GDALTranslate args: convert TO ISIS3 format. This is a
        // DIFFERENT entry path from the reference harness (which never sets an
        // output driver), and it forces ISIS3Dataset::Create ->
        // ISIS3Dataset::BuildLabel() -> CPLJsonObject operator[]/insert/add.
        char** papszArgv = nullptr;
        papszArgv = CSLAddString(papszArgv, "-of");
        papszArgv = CSLAddString(papszArgv, "ISIS3");
        papszArgv = CSLAddString(papszArgv, "-limit_outsize");
        papszArgv = CSLAddString(papszArgv, "1000000");
        // Keep it to one band to bound work while still building a full label.
        if (nBands > 1)
        {
            papszArgv = CSLAddString(papszArgv, "-b");
            papszArgv = CSLAddString(papszArgv, "1");
        }

        GDALTranslateOptions* psOptions =
            GDALTranslateOptionsNew(papszArgv, nullptr);
        if (psOptions != nullptr)
        {
            int bUsageError = FALSE;
            GDALDatasetH hOutDS = GDALTranslate(
                "/vsimem/out.lbl", hSrcDS, psOptions, &bUsageError);

            if (hOutDS != nullptr)
            {
                GDALDataset* poOutDS =
                    reinterpret_cast<GDALDataset*>(hOutDS);

                // --- Metamorphic oracle: geometry preservation ---
                // A correct translate (single band carve, no resampling) must
                // preserve raster X/Y dimensions. Only check when we did not
                // request a band subset that could not change geometry anyway.
                int outX = poOutDS->GetRasterXSize();
                int outY = poOutDS->GetRasterYSize();
                if (outX != nXSize || outY != nYSize)
                {
                    fprintf(stderr,
                        "[oracle:isis3_geometry] translate changed raster "
                        "dimensions %dx%d -> %dx%d\n",
                        nXSize, nYSize, outX, outY);
                    std::abort();
                }

                // --- Metamorphic oracle: band count sanity ---
                int outBands = poOutDS->GetRasterCount();
                int expectBands = (nBands > 1) ? 1 : nBands;
                if (outBands != expectBands)
                {
                    fprintf(stderr,
                        "[oracle:isis3_bandcount] expected %d band(s) in ISIS3 "
                        "output, got %d\n",
                        expectBands, outBands);
                    std::abort();
                }

                GDALClose(hOutDS);

                // --- Round-trip / re-entrancy: re-open the ISIS3 we just wrote.
                // This drives the ISIS3 label PARSE path over a label that the
                // write path just emitted via the same JSON object machinery,
                // exercising a distinct call order into CPLJsonObject.
                GDALDatasetH hReopen =
                    GDALOpen("/vsimem/out.lbl", GA_ReadOnly);
                if (hReopen != nullptr)
                {
                    GDALDataset* poRe =
                        reinterpret_cast<GDALDataset*>(hReopen);

                    // Oracle: a self-produced ISIS3 must re-open with the same
                    // geometry it was written with.
                    if (poRe->GetRasterXSize() != outX ||
                        poRe->GetRasterYSize() != outY)
                    {
                        fprintf(stderr,
                            "[oracle:isis3_roundtrip_geom] re-opened ISIS3 "
                            "geometry %dx%d != written %dx%d\n",
                            poRe->GetRasterXSize(), poRe->GetRasterYSize(),
                            outX, outY);
                        std::abort();
                    }

                    // Re-translate the re-opened dataset back to ISIS3.
                    // Idempotence-ish: the second label build over the first
                    // output should also produce the same geometry. This walks
                    // BuildLabel yet again with a freshly-parsed source.
                    char** papszArgv2 = nullptr;
                    papszArgv2 = CSLAddString(papszArgv2, "-of");
                    papszArgv2 = CSLAddString(papszArgv2, "ISIS3");
                    papszArgv2 = CSLAddString(papszArgv2, "-limit_outsize");
                    papszArgv2 = CSLAddString(papszArgv2, "1000000");

                    GDALTranslateOptions* psOptions2 =
                        GDALTranslateOptionsNew(papszArgv2, nullptr);
                    if (psOptions2 != nullptr)
                    {
                        int bUsageError2 = FALSE;
                        GDALDatasetH hOut2 = GDALTranslate(
                            "/vsimem/out2.lbl", hReopen, psOptions2,
                            &bUsageError2);
                        if (hOut2 != nullptr)
                        {
                            GDALDataset* poOut2 =
                                reinterpret_cast<GDALDataset*>(hOut2);
                            if (poOut2->GetRasterXSize() != outX ||
                                poOut2->GetRasterYSize() != outY)
                            {
                                fprintf(stderr,
                                    "[oracle:isis3_idempotent_geom] second "
                                    "ISIS3 build geometry %dx%d != %dx%d\n",
                                    poOut2->GetRasterXSize(),
                                    poOut2->GetRasterYSize(), outX, outY);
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

    // Also drive the generic metadata/label-construction path on the source
    // itself: fetching metadata domains forces the ISIS3 driver's lazy label
    // JSON object population through operator[]/add on the SOURCE object, a
    // distinct call into the same region from the write path above.
    {
        char** papszDomains = poSrcDS->GetMetadataDomainList();
        if (papszDomains != nullptr)
        {
            for (char** p = papszDomains; *p != nullptr; ++p)
            {
                (void)poSrcDS->GetMetadata(*p);
            }
            CSLDestroy(papszDomains);
        }
        // Common ISIS3-specific domain.
        (void)poSrcDS->GetMetadata("json:ISIS3");
    }

    GDALClose(hSrcDS);

    CPLPopErrorHandler();
    cleanup_vsimem();
    return 0;
}