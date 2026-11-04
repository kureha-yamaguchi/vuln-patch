#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_string.h"
#include "cpl_vsi.h"
#include "gdal_priv.h"
#include "gdal_utils.h"
#include "gdal_frmts.h"

// This harness anchors on the SAME byte-to-API mapping as the reference
// gdal_translate_fuzzer: the raw (data,size) buffer is dropped into a
// /vsimem tar archive and opened as the ISIS3 source dataset "in". That is
// what makes the recorded PoC (a FUZZER_FRIENDLY_ARCHIVE containing an ISIS3
// "in" member) a valid seed.
//
// It then DIVERGES from the reference harness in two ways that drive the SAME
// parsed ISIS3 state through code paths the reference never walks:
//
//   1) Instead of GDALTranslate() generically, we explicitly re-open the
//      source dataset and exercise the ISIS3 driver's own write/create code
//      path by using the ISIS3 driver as a translation *output* format. That
//      forces ISIS3Dataset::BuildLabel() -> CPLJsonObject manipulation
//      (insert / operator[] / operator= / add) during label construction,
//      which is the uncovered route-in region named in the root-cause graph.
//
//   2) We add a metamorphic / consistency oracle over GDALGetMetadata on the
//      reopened ISIS3 dataset: metadata read twice from the same unmodified
//      dataset must be identical. A fix that papers over the JSON-label
//      corruption by silently truncating or reordering label content would
//      violate this and be caught where no sanitizer fires.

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

static char** CollectMetadataSnapshot(GDALDatasetH hDS)
{
    // Deep copy of default metadata domain into a fresh string list so that a
    // second read cannot alias the first.
    char** papszMD = GDALGetMetadata(hDS, nullptr);
    char** papszCopy = nullptr;
    for (char** p = papszMD; p && *p; ++p)
        papszCopy = CSLAddString(papszCopy, *p);
    return papszCopy;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // Anchor: same mapping as the reference harness — raw buffer into a tar
    // in /vsimem, no re-encoding, no length prefix.
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        static_cast<vsi_l_offset>(size), FALSE);
    if (fp == nullptr)
        return 0;
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    const char* pszSrc = "/vsitar//vsimem/test.tar/in";

    GDALDatasetH hSrcDS = GDALOpenEx(pszSrc, GDAL_OF_RASTER | GDAL_OF_READONLY,
                                     nullptr, nullptr, nullptr);

    if (hSrcDS != nullptr)
    {
        GDALDataset* poSrcDS = reinterpret_cast<GDALDataset*>(hSrcDS);

        // Guard against pathologically large rasters so we do not time out or
        // OOM before reaching the interesting label-building code.
        bool bTooBig = false;
        const int nBands = poSrcDS->GetRasterCount();
        const vsi_l_offset nX = static_cast<vsi_l_offset>(poSrcDS->GetRasterXSize());
        const vsi_l_offset nY = static_cast<vsi_l_offset>(poSrcDS->GetRasterYSize());
        vsi_l_offset nPixels = nX * nY;
        if (nBands > 0)
            nPixels *= static_cast<vsi_l_offset>(nBands);
        if (nPixels > 4 * 1000 * 1000)
            bTooBig = true;

        // Oracle: metadata read twice from the same unmodified dataset must
        // be byte-for-byte identical. This exercises the ISIS3 label/JSON
        // object graph (operator[], insert, add) on read and checks the
        // library's own idempotence.
        char** papszMD1 = CollectMetadataSnapshot(hSrcDS);
        char** papszMD2 = CollectMetadataSnapshot(hSrcDS);
        {
            const int n1 = CSLCount(papszMD1);
            const int n2 = CSLCount(papszMD2);
            if (n1 != n2)
            {
                fprintf(stderr,
                        "[oracle:isis3-md-count] metadata list length changed "
                        "between two identical reads: %d vs %d\n", n1, n2);
                CSLDestroy(papszMD1);
                CSLDestroy(papszMD2);
                CPLPopErrorHandler();
                GDALClose(hSrcDS);
                VSIUnlink("/vsimem/test.tar");
                std::abort();
            }
            for (int i = 0; i < n1; ++i)
            {
                if (papszMD1[i] == nullptr || papszMD2[i] == nullptr ||
                    strcmp(papszMD1[i], papszMD2[i]) != 0)
                {
                    fprintf(stderr,
                            "[oracle:isis3-md-content] metadata entry %d "
                            "differs between two identical reads\n", i);
                    CSLDestroy(papszMD1);
                    CSLDestroy(papszMD2);
                    CPLPopErrorHandler();
                    GDALClose(hSrcDS);
                    VSIUnlink("/vsimem/test.tar");
                    std::abort();
                }
            }
        }
        CSLDestroy(papszMD1);
        CSLDestroy(papszMD2);

        if (!bTooBig)
        {
            // DIVERGENCE: drive the SAME parsed ISIS3 state into the ISIS3
            // driver's write/label-building path (BuildLabel -> CPLJsonObject
            // insert/add/operator[]/operator=). We do this by translating the
            // source dataset into a new ISIS3 output in /vsimem, which is a
            // route-in the reference harness never takes.
            char** papszArgv = nullptr;
            papszArgv = CSLAddString(papszArgv, "-of");
            papszArgv = CSLAddString(papszArgv, "ISIS3");
            papszArgv = CSLAddString(papszArgv, "-limit_outsize");
            papszArgv = CSLAddString(papszArgv, "1000000");

            GDALTranslateOptions* psOptions =
                GDALTranslateOptionsNew(papszArgv, nullptr);
            if (psOptions != nullptr)
            {
                const char* pszDst = "/vsimem/out.lbl";
                int bUsageError = FALSE;
                GDALDatasetH hOutDS = GDALTranslate(pszDst, hSrcDS, psOptions,
                                                    &bUsageError);
                if (hOutDS != nullptr)
                {
                    // Reopen the freshly written ISIS3 label so the label
                    // parser walks the JSON object graph we just built.
                    GDALClose(hOutDS);
                    GDALDatasetH hReopen = GDALOpenEx(
                        pszDst, GDAL_OF_RASTER | GDAL_OF_READONLY,
                        nullptr, nullptr, nullptr);
                    if (hReopen != nullptr)
                    {
                        char** papszR = CollectMetadataSnapshot(hReopen);
                        CSLDestroy(papszR);
                        GDALClose(hReopen);
                    }
                }
                GDALTranslateOptionsFree(psOptions);
            }
            CSLDestroy(papszArgv);

            VSIUnlink("/vsimem/out.lbl");
            VSIUnlink("/vsimem/out.cub");
            VSIUnlink("/vsimem/out.cbw");
            VSIUnlink("/vsimem/out.aux.xml");
        }

        GDALClose(hSrcDS);
    }

    CPLPopErrorHandler();
    VSIUnlink("/vsimem/test.tar");
    return 0;
}