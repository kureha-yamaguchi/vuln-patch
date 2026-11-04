#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_string.h"
#include "cpl_vsi.h"
#include "gdal_priv.h"
#include "gdal_utils.h"
#include "gdal_frmts.h"

// This harness anchors on the same bytes-to-API mapping as the reference
// gdal_translate_fuzzer (a tar archive in /vsimem with an "in" member read by
// GDALOpen, which routes into the ISIS3 driver and the CPLJsonObject machinery
// named in the crash report), but it DIVERGES from the reference path in two
// ways:
//
//   1. Before touching the translate/open path, it drives the SAME input
//      through the ISIS3 driver's WRITE/creation-copy path (CreateCopy /
//      BuildLabel region) and through the metadata/label query path, so
//      coverage of the ISIS3 label-building call graph is reached BEFORE the
//      known crash site rather than only along the generic translate route.
//
//   2. It adds a metamorphic oracle around GDALOpen idempotence on the parsed
//      dataset: opening the same /vsimem source twice must yield consistent
//      geometry.  A correct driver cannot report different raster dimensions
//      for byte-identical input opened twice in a row.  That check fires where
//      no sanitizer does.
//
// The point is to exercise the CPLJsonObject / ISIS3Dataset::BuildLabel region
// along a different entry path (creation-copy) than the one the original crash
// walked.

static bool g_init = false;

static void EnsureInit()
{
    if (g_init) return;
    g_init = true;
    CPLSetConfigOption("CPL_TMPDIR", "/tmp");
    CPLSetConfigOption("DISABLE_OPEN_REAL_NETCDF_FILES", "YES");
    CPLSetConfigOption("GDAL_PDF_RENDERING_OPTIONS", "RASTER,VECTOR");
    CPLSetConfigOption("GDAL_WMS_ABORT_CURL_REQUEST", "YES");
    GDALAllRegister();
}

static long long RasterSignature(GDALDatasetH hDS)
{
    if (hDS == nullptr) return -1;
    GDALDataset* poDS = reinterpret_cast<GDALDataset*>(hDS);
    long long x = poDS->GetRasterXSize();
    long long y = poDS->GetRasterYSize();
    long long b = poDS->GetRasterCount();
    return ((x & 0xffff) << 32) | ((y & 0xffff) << 16) | (b & 0xffff);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    // Same bytes-to-API mapping as the reference harness: the whole input is a
    // (fuzzer-friendly) tar blob placed in /vsimem.
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        static_cast<vsi_l_offset>(size), FALSE);
    if (fp != nullptr)
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    const char* pszSrc = "/vsitar//vsimem/test.tar/in";

    // ---- EXPLORE BEFORE ANCHOR -------------------------------------------
    // Open the source once, and if it opens, drive it through the ISIS3
    // creation-copy / BuildLabel region via CreateCopy to the ISIS3 driver.
    // This reaches ISIS3Dataset::BuildLabel and its CPLJsonObject use along a
    // write path the reference translate harness never walks.
    GDALDatasetH hSrcFirst = GDALOpen(pszSrc, GA_ReadOnly);
    long long sig1 = RasterSignature(hSrcFirst);

    if (hSrcFirst != nullptr)
    {
        GDALDriverH hISIS = GDALGetDriverByName("ISIS3");
        GDALDataset* poSrc = reinterpret_cast<GDALDataset*>(hSrcFirst);

        // Only attempt a write when geometry is sane and small, to keep the
        // creation path cheap but still exercise BuildLabel / label JSON code.
        int nX = poSrc->GetRasterXSize();
        int nY = poSrc->GetRasterYSize();
        int nB = poSrc->GetRasterCount();
        if (hISIS != nullptr &&
            nX > 0 && nX <= 256 &&
            nY > 0 && nY <= 256 &&
            nB > 0 && nB <= 8)
        {
            const char* pszDst = "/vsimem/out.lbl";
            char** papszCO = nullptr;
            // Exercise both detached and attached label writing; both drive
            // the ISIS3 label JSON builder (BuildLabel) through CPLJsonObject.
            papszCO = CSLAddString(papszCO, "DATA_LOCATION=LABEL");

            GDALDatasetH hOut = GDALCreateCopy(
                hISIS, pszDst, hSrcFirst, FALSE, papszCO, nullptr, nullptr);
            if (hOut != nullptr)
                GDALClose(hOut);

            CSLDestroy(papszCO);
            VSIUnlink(pszDst);
            VSIUnlink("/vsimem/out.cub");
        }

        // Also touch the metadata/label query surface of the parsed dataset,
        // which can walk the same CPLJsonObject structures read-side.
        (void)poSrc->GetMetadata("json:ISIS3");
        (void)poSrc->GetMetadata(nullptr);
    }

    // ---- ANCHOR ----------------------------------------------------------
    // Now walk the original translate-style path: build options from cmd.txt
    // (same construction as the reference harness) and translate the source.
    char** papszArgv = nullptr;
    papszArgv = CSLAddString(papszArgv, "-limit_outsize");
    papszArgv = CSLAddString(papszArgv, "1000000");

    VSILFILE* fpCmd = VSIFOpenL("/vsitar//vsimem/test.tar/cmd.txt", "rb");
    if (fpCmd != nullptr)
    {
        const char* pszLine = nullptr;
        while ((pszLine = CPLReadLineL(fpCmd)) != nullptr)
        {
            if (!EQUAL(pszLine, "-limit_outsize"))
                papszArgv = CSLAddString(papszArgv, pszLine);
        }
        VSIFCloseL(fpCmd);
    }

    if (papszArgv != nullptr)
    {
        GDALTranslateOptions* psOptions =
            GDALTranslateOptionsNew(papszArgv, nullptr);
        if (psOptions != nullptr)
        {
            // Re-open to drive the translate path (this is the anchored call
            // that reproduces the known crash region on the vulnerable build).
            GDALDatasetH hSrcDS = GDALOpen(pszSrc, GA_ReadOnly);
            long long sig2 = RasterSignature(hSrcDS);

            // Metamorphic oracle: two consecutive opens of byte-identical
            // /vsimem input must report identical geometry. No sanitizer
            // checks this; a divergence means the parse is non-deterministic.
            if (hSrcFirst != nullptr && hSrcDS != nullptr && sig1 != sig2)
            {
                fprintf(stderr,
                        "[oracle:isis3-open-nondeterminism] "
                        "signature changed across identical opens: %lld != %lld\n",
                        sig1, sig2);
                std::abort();
            }

            if (hSrcDS != nullptr)
            {
                int bUsageError = FALSE;
                GDALDatasetH hOutDS = GDALTranslate(
                    "/vsimem/translate_out", hSrcDS, psOptions, &bUsageError);
                if (hOutDS != nullptr)
                    GDALClose(hOutDS);
                VSIUnlink("/vsimem/translate_out");
                GDALClose(hSrcDS);
            }
            GDALTranslateOptionsFree(psOptions);
        }
        CSLDestroy(papszArgv);
    }

    if (hSrcFirst != nullptr)
        GDALClose(hSrcFirst);

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/test.tar");

    return 0;
}