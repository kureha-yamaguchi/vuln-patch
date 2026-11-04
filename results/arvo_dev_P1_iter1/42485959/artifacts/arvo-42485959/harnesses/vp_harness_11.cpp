/******************************************************************************
 * GDAL sibling-bug harness for the ISIS3 driver / CPLJsonObject region.
 *
 * Root cause under study: deep / re-entrant construction of CPLJsonObject
 * (isis3dataset.cpp) blows the ASan fake-stack during label building. The
 * recorded PoC enters via GDALOpen() on an ISIS3 payload inside a tar, which
 * drives label parsing (BuildLabel / operator[] / insert / add).
 *
 * This harness keeps the SAME bytes-to-API mapping as the reference
 * gdal_translate_fuzzer (VSIFileFromMemBuffer "/vsimem/test.tar", GDALOpen on
 * "/vsitar//vsimem/test.tar/in"), so the PoC remains a valid seed. But instead
 * of re-running GDALTranslate (the already-walked path), it:
 *
 *   1) EXPLORE BEFORE ANCHOR: opens the dataset for UPDATE and exercises
 *      metadata read/write round-trips — these drive ISIS3Dataset::BuildLabel()
 *      and the CPLJsonObject operator[]/insert/add tree along a call sequence
 *      the translate path does not take (write side, re-entrant label rebuild).
 *
 *   2) Adds a metamorphic oracle on dataset geometry/metadata that no
 *      sanitizer checks: properties must be stable across a re-open of the
 *      same bytes (idempotence of parse). A disagreement => tagged abort.
 *
 *   3) Only then anchors on the generic open/translate-like path.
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

// Snapshot of the invariant-bearing properties of a dataset, taken via the
// public C API only. Used for the cross-reopen metamorphic oracle.
struct DSShape {
    bool   opened;
    int    nBands;
    int    nX;
    int    nY;
    double gt[6];
    bool   haveGT;
};

static DSShape SnapshotShape(const char* pszPath, GDALAccess eAccess)
{
    DSShape s;
    memset(&s, 0, sizeof(s));
    GDALDatasetH hDS = GDALOpenEx(pszPath,
                                  (eAccess == GA_Update ? GDAL_OF_UPDATE : 0) |
                                  GDAL_OF_RASTER,
                                  nullptr, nullptr, nullptr);
    if (hDS == nullptr)
        return s;
    s.opened = true;
    s.nBands = GDALGetRasterCount(hDS);
    s.nX = GDALGetRasterXSize(hDS);
    s.nY = GDALGetRasterYSize(hDS);
    if (GDALGetGeoTransform(hDS, s.gt) == CE_None)
        s.haveGT = true;

    // Touch metadata domains: this forces the ISIS3 driver to materialise its
    // label tree (CPLJsonObject operator[]/insert/add) during read.
    char** papszMD = GDALGetMetadata(hDS, nullptr);
    (void)papszMD;
    char** papszMDjson = GDALGetMetadata(hDS, "json:ISIS3");
    (void)papszMDjson;

    // Exercise per-band metadata too (another entry into the label tree).
    for (int i = 1; i <= s.nBands && i <= 8; i++)
    {
        GDALRasterBandH hB = GDALGetRasterBand(hDS, i);
        if (hB)
        {
            (void)GDALGetMetadata(hB, nullptr);
            int bGotMin = FALSE, bGotMax = FALSE;
            (void)GDALGetRasterMinimum(hB, &bGotMin);
            (void)GDALGetRasterMaximum(hB, &bGotMax);
        }
    }

    GDALClose(hDS);
    return s;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // Keep the reference harness's bytes->API mapping: raw buffer becomes a
    // tar in /vsimem, members accessed through /vsitar//vsimem/...
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)), size, FALSE);
    if (fp)
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    const char* pszIn = "/vsitar//vsimem/test.tar/in";

    // ---- EXPLORE BEFORE ANCHOR ----------------------------------------
    // (1) Open for UPDATE and drive the write-side label machinery. Setting
    //     metadata on an ISIS3 dataset triggers BuildLabel() on close/flush,
    //     which rebuilds the CPLJsonObject tree along a path the generic
    //     translate flow never takes.
    {
        GDALDatasetH hDS = GDALOpenEx(pszIn, GDAL_OF_UPDATE | GDAL_OF_RASTER,
                                      nullptr, nullptr, nullptr);
        if (hDS != nullptr)
        {
            // Inject label content derived from the fuzzed bytes so the
            // re-entrant insert/add path sees attacker-influenced keys/values.
            char szKey[32];
            char szVal[64];
            unsigned seed = (unsigned)(size ? data[size - 1] : 0);
            snprintf(szKey, sizeof(szKey), "FUZZ_KEY_%u", seed & 0xff);
            size_t vlen = size < 48 ? size : 48;
            size_t j = 0;
            for (size_t i = 0; i < vlen && j + 1 < sizeof(szVal); i++)
            {
                char c = (char)data[i];
                // keep it printable to avoid trivially rejected metadata
                szVal[j++] = (c >= 32 && c < 127) ? c : '_';
            }
            szVal[j] = '\0';

            GDALSetMetadataItem(hDS, szKey, szVal, nullptr);
            // A second item to force list growth / insert at a position.
            GDALSetMetadataItem(hDS, "FUZZ_KEY_B", szVal, "ISIS3");

            // Per-band metadata write -> another route into the label tree.
            int nB = GDALGetRasterCount(hDS);
            if (nB >= 1)
            {
                GDALRasterBandH hB = GDALGetRasterBand(hDS, 1);
                if (hB)
                    GDALSetMetadataItem(hB, "FUZZ_BAND_KEY", szVal, nullptr);
            }

            // FlushCache forces label serialisation now (BuildLabel).
            GDALFlushCache(hDS);
            GDALClose(hDS); // close also rebuilds/writes the label
        }
    }

    // (2) METAMORPHIC ORACLE: parsing the same bytes twice must yield the same
    //     geometry. Any correct parser is deterministic across identical input.
    {
        DSShape a = SnapshotShape(pszIn, GA_ReadOnly);
        DSShape b = SnapshotShape(pszIn, GA_ReadOnly);

        if (a.opened && b.opened)
        {
            if (a.nBands != b.nBands || a.nX != b.nX || a.nY != b.nY)
            {
                CPLPopErrorHandler();
                fprintf(stderr,
                        "[oracle:isis3-reparse-shape] "
                        "unstable raster geometry across identical re-open: "
                        "(%d,%d,%d) vs (%d,%d,%d)\n",
                        a.nBands, a.nX, a.nY, b.nBands, b.nX, b.nY);
                std::abort();
            }
            if (a.haveGT != b.haveGT)
            {
                CPLPopErrorHandler();
                fprintf(stderr,
                        "[oracle:isis3-reparse-gt-presence] "
                        "geotransform presence unstable across re-open\n");
                std::abort();
            }
            if (a.haveGT && b.haveGT)
            {
                for (int i = 0; i < 6; i++)
                {
                    if (a.gt[i] != b.gt[i])
                    {
                        CPLPopErrorHandler();
                        fprintf(stderr,
                                "[oracle:isis3-reparse-gt] "
                                "geotransform[%d] unstable across re-open: "
                                "%.17g vs %.17g\n",
                                i, a.gt[i], b.gt[i]);
                        std::abort();
                    }
                }
            }
        }
        else if (a.opened != b.opened)
        {
            CPLPopErrorHandler();
            fprintf(stderr,
                    "[oracle:isis3-reparse-open] "
                    "open success unstable across identical re-open: %d vs %d\n",
                    (int)a.opened, (int)b.opened);
            std::abort();
        }
    }

    // ---- ANCHOR --------------------------------------------------------
    // Generic read-side open, matching the region the original crash touches,
    // but reached last so the exploration above is what the fixed build runs.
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
            GDALDatasetH hSrcDS = GDALOpen(pszIn, GA_ReadOnly);
            if (hSrcDS != nullptr)
            {
                int bErr = FALSE;
                GDALDatasetH hOutDS = GDALTranslate(
                    "/vsimem/out.lbl", hSrcDS, psOptions, &bErr);
                if (hOutDS)
                    GDALClose(hOutDS);
                GDALClose(hSrcDS);
            }
            GDALTranslateOptionsFree(psOptions);
        }
        CSLDestroy(papszArgv);
    }

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/out.lbl");
    VSIUnlink("/vsimem/test.tar");

    return 0;
}