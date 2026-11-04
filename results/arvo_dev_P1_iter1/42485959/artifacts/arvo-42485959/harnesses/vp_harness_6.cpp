/******************************************************************************
 * Variant-analysis harness for the ISIS3 / CPLJsonObject root cause.
 *
 * The recorded crash is a deep-recursion / fake-stack overflow that surfaces
 * inside CPLJsonObject's machinery while the ISIS3 driver builds and serialises
 * a label tree (BuildLabel -> operator[] -> insert -> add -> CPLJsonObject()).
 * The recursion is driven by the structure of the ISIS3 PDS label that the
 * driver parses from the input file.
 *
 * Rather than re-walk the generic GDALTranslate path (which re-finds the
 * already-reported asan_thread.cc stack assertion), this harness:
 *
 *   1. Opens the parsed dataset directly and, BEFORE touching the crashing
 *      serialisation path, exercises other public entry points on the
 *      parsed state (metadata domains, raster band queries, driver round-trip
 *      via CreateCopy into the ISIS3 driver — which is what actually calls
 *      BuildLabel / the CPLJsonObject tree builders). This opens coverage into
 *      the route-in functions (operator[], insert, add, operator=) that no
 *      existing target reaches.
 *
 *   2. Adds a tagged metamorphic/structural oracle: if the ISIS3 driver
 *      successfully writes a label (CreateCopy succeeds) then re-opening that
 *      product must preserve the raster geometry it just wrote. A disagreement
 *      is a label-building bug that no sanitizer would flag.
 *
 * The bytes-to-API mapping of the reference harness is preserved verbatim:
 * (data,size) -> /vsimem tar -> /vsitar//vsimem/test.tar/in.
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
    // Keep output rasters tiny, like the reference target.
    CPLSetConfigOption("GDAL_CACHEMAX", "16");
    GDALAllRegister();
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // Same bytes-to-API mapping as the reference harness: wrap the raw input in
    // an in-memory tar and let the archive provide the "in" member.
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        static_cast<vsi_l_offset>(size), FALSE);
    if (fp != nullptr)
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hSrcDS =
        GDALOpen("/vsitar//vsimem/test.tar/in", GA_ReadOnly);

    if (hSrcDS != nullptr)
    {
        GDALDataset* poSrcDS = reinterpret_cast<GDALDataset*>(hSrcDS);

        // ---- EXPLORE BEFORE ANCHOR -------------------------------------
        // Drive the parsed state through public queries first. These touch
        // the metadata / band machinery that the ISIS3 driver populates from
        // its CPLJsonObject label tree, opening coverage without yet entering
        // the serialisation path that reproduces the known crash.
        const int nBands = poSrcDS->GetRasterCount();
        const int nXSize = poSrcDS->GetRasterXSize();
        const int nYSize = poSrcDS->GetRasterYSize();

        // Walk every metadata domain (ISIS3 exposes its label here).
        char** papszDomains = poSrcDS->GetMetadataDomainList();
        for (char** p = papszDomains; p && *p; ++p)
        {
            char** md = poSrcDS->GetMetadata(*p);
            // Touch each key so lazy evaluation actually runs.
            for (char** q = md; q && *q; ++q)
            {
                volatile size_t l = strlen(*q);
                (void)l;
            }
        }
        CSLDestroy(papszDomains);

        for (int iB = 1; iB <= nBands; ++iB)
        {
            GDALRasterBand* poBand = poSrcDS->GetRasterBand(iB);
            if (!poBand) continue;
            int bGotMin = FALSE, bGotMax = FALSE;
            (void)poBand->GetMinimum(&bGotMin);
            (void)poBand->GetMaximum(&bGotMax);
            (void)poBand->GetColorInterpretation();
            (void)poBand->GetUnitType();
            (void)poBand->GetMetadata("");
        }

        // Guard the heavy label-building path: only attempt it on
        // small, sane geometries so we exercise the label builder rather
        // than drown in huge pixel allocations.
        const bool bSmall =
            nBands > 0 && nBands < 8 &&
            nXSize > 0 && nXSize < 256 &&
            nYSize > 0 && nYSize < 256;

        // ---- ANCHOR (different entry path) -----------------------------
        // Instead of GDALTranslate's generic path, route the SAME parsed
        // state into the ISIS3 driver's own CreateCopy. That is exactly what
        // invokes ISIS3Dataset::BuildLabel() -> operator[] -> insert ->
        // add -> CPLJsonObject(): the route-in chain no existing target
        // reaches. Reaching the recursive fake-stack site this way gives a
        // different call stack than GDALTranslate.
        if (bSmall)
        {
            GDALDriver* poISIS3 = reinterpret_cast<GDALDriver*>(
                GDALGetDriverByName("ISIS3"));
            if (poISIS3 != nullptr)
            {
                const char* pszOut = "/vsimem/isis3_out.lbl";
                char** papszCreateOpts = nullptr;
                // Exercise both label encodings to vary the BuildLabel path.
                papszCreateOpts = CSLSetNameValue(
                    papszCreateOpts, "DATA_ENCODING", "RAW");

                GDALDataset* poDst = poISIS3->CreateCopy(
                    pszOut, poSrcDS, FALSE, papszCreateOpts,
                    nullptr, nullptr);

                CSLDestroy(papszCreateOpts);

                if (poDst != nullptr)
                {
                    // Capture geometry we believe we just serialised.
                    const int outX = poDst->GetRasterXSize();
                    const int outY = poDst->GetRasterYSize();
                    const int outB = poDst->GetRasterCount();
                    GDALClose(poDst);

                    // ---- ORACLE ----------------------------------------
                    // Re-open the product we just wrote. A correct label
                    // builder must round-trip the raster geometry. If the
                    // reloaded dimensions disagree with what CreateCopy
                    // reported, BuildLabel emitted an inconsistent label —
                    // a bug no sanitizer catches.
                    GDALDatasetH hRe = GDALOpen(pszOut, GA_ReadOnly);
                    if (hRe != nullptr)
                    {
                        GDALDataset* poRe =
                            reinterpret_cast<GDALDataset*>(hRe);
                        const int reX = poRe->GetRasterXSize();
                        const int reY = poRe->GetRasterYSize();
                        const int reB = poRe->GetRasterCount();

                        if (reX != outX || reY != outY || reB != outB)
                        {
                            fprintf(stderr,
                                "[oracle:isis3-label-roundtrip] "
                                "geometry mismatch after CreateCopy: "
                                "wrote %dx%d bands=%d, "
                                "reloaded %dx%d bands=%d\n",
                                outX, outY, outB, reX, reY, reB);
                            GDALClose(hRe);
                            std::abort();
                        }
                        GDALClose(hRe);
                    }
                }

                // Clean up any product fragments.
                VSIUnlink(pszOut);
                VSIUnlink("/vsimem/isis3_out.cub");
                VSIUnlink("/vsimem/isis3_out.lbl");
            }
        }

        GDALClose(hSrcDS);
    }

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/test.tar");

    return 0;
}