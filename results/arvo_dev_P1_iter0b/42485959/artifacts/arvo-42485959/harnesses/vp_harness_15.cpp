/******************************************************************************
 * Sibling-bug harness for the ISIS3 driver / CPLJsonObject root cause.
 *
 * Root cause (from the crash report): the ISIS3 dataset path exercises the
 * ISIS3 label building / JSON object machinery (CPLJsonObject ctor, add,
 * insert, operator[], operator=, ISIS3Dataset::BuildLabel). The original
 * fault surfaced as deep/recursive stack usage while constructing JSON label
 * trees. Rather than re-run plain GDALTranslate (which re-finds the already
 * known crash), we open the SAME input-shape ISIS3 dataset and drive it
 * through a DIFFERENT call sequence: open -> metadata enumeration ->
 * CreateCopy via the ISIS3 driver (which calls ISIS3Dataset::BuildLabel and
 * the whole CPLJsonObject route-in chain) -> re-open the written product.
 *
 * We also add a metamorphic oracle around the ISIS3 label round-trip:
 * if a dataset created through the ISIS3 driver's CreateCopy cannot itself
 * be re-opened with consistent raster geometry, that disagreement is
 * reported where no sanitizer would fire.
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
    // Keep generated rasters tiny.
    CPLSetConfigOption("GDAL_CACHEMAX", "16");
    GDALAllRegister();
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *buf, size_t len)
{
    // Same bytes->API mapping as the reference harness: wrap the raw input
    // as the tar container mounted at /vsimem/test.tar.
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(buf)), len, FALSE);
    if (fp)
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Open the ISIS3 (or any detected) source through the SAME path shape the
    // reference harness uses, but drive it through a DIFFERENT call sequence.
    GDALDatasetH hSrcDS = GDALOpenEx(
        "/vsitar//vsimem/test.tar/in",
        GDAL_OF_RASTER, nullptr, nullptr, nullptr);

    if (hSrcDS != nullptr)
    {
        GDALDataset* poSrcDS = reinterpret_cast<GDALDataset*>(hSrcDS);

        const int nXSize = poSrcDS->GetRasterXSize();
        const int nYSize = poSrcDS->GetRasterYSize();
        const int nBands = poSrcDS->GetRasterCount();

        // Enumerate metadata domains - touches label machinery.
        char** papszDomains = poSrcDS->GetMetadataDomainList();
        if (papszDomains)
        {
            for (char** p = papszDomains; *p; ++p)
            {
                poSrcDS->GetMetadata(*p);
            }
            CSLDestroy(papszDomains);
        }
        poSrcDS->GetMetadata(nullptr);

        // Bound the raster size so CreateCopy stays cheap but still exercises
        // the ISIS3Dataset::BuildLabel / CPLJsonObject route-in chain.
        const bool bReasonable =
            nXSize > 0 && nYSize > 0 && nBands > 0 &&
            static_cast<long long>(nXSize) * nYSize <= 64LL * 1024LL &&
            nBands <= 16;

        if (bReasonable)
        {
            GDALDriverH hISIS3 = GDALGetDriverByName("ISIS3");
            if (hISIS3 != nullptr)
            {
                const char* pszOut = "/vsimem/out_isis3.lbl";

                // Options that push the label builder to emit richer JSON
                // structure (history / nested labels).
                char** papszOpts = nullptr;
                papszOpts = CSLAddString(papszOpts, "DATA_LOCATION=LABEL");
                papszOpts = CSLAddString(papszOpts, "USE_SRC_LABEL=YES");
                papszOpts = CSLAddString(papszOpts, "USE_SRC_HISTORY=YES");
                papszOpts = CSLAddString(papszOpts, "ADD_GDAL_HISTORY=YES");

                GDALDatasetH hOut = GDALCreateCopy(
                    hISIS3, pszOut, hSrcDS,
                    FALSE, papszOpts, nullptr, nullptr);

                CSLDestroy(papszOpts);

                if (hOut != nullptr)
                {
                    GDALDataset* poOut = reinterpret_cast<GDALDataset*>(hOut);
                    const int nOutX = poOut->GetRasterXSize();
                    const int nOutY = poOut->GetRasterYSize();
                    const int nOutB = poOut->GetRasterCount();

                    // Metamorphic oracle: an ISIS3 product produced by
                    // CreateCopy from a valid source must preserve raster
                    // geometry. A correct implementation never silently
                    // changes dimensions here. This fires where no sanitizer
                    // does (pure wrong-output / corrupted-label symptom).
                    if (nOutX != nXSize || nOutY != nYSize || nOutB != nBands)
                    {
                        fprintf(stderr,
                            "[oracle:isis3-createcopy-geometry] "
                            "src=%dx%dx%d out=%dx%dx%d\n",
                            nXSize, nYSize, nBands,
                            nOutX, nOutY, nOutB);
                        GDALClose(hOut);
                        GDALClose(hSrcDS);
                        CPLPopErrorHandler();
                        std::abort();
                    }

                    GDALClose(hOut);

                    // Re-open the written label: exercises the read path of
                    // the freshly-built JSON label (second, distinct route
                    // through CPLJsonObject construction).
                    GDALDatasetH hReopen = GDALOpenEx(
                        pszOut, GDAL_OF_RASTER, nullptr, nullptr, nullptr);
                    if (hReopen != nullptr)
                    {
                        GDALDataset* poRe =
                            reinterpret_cast<GDALDataset*>(hReopen);
                        const int nReX = poRe->GetRasterXSize();
                        const int nReY = poRe->GetRasterYSize();
                        const int nReB = poRe->GetRasterCount();

                        // Round-trip oracle: write-then-read must agree on
                        // geometry for any correct label serialization.
                        if (nReX != nXSize || nReY != nYSize ||
                            nReB != nBands)
                        {
                            fprintf(stderr,
                                "[oracle:isis3-roundtrip-geometry] "
                                "src=%dx%dx%d reopen=%dx%dx%d\n",
                                nXSize, nYSize, nBands,
                                nReX, nReY, nReB);
                            GDALClose(hReopen);
                            GDALClose(hSrcDS);
                            CPLPopErrorHandler();
                            std::abort();
                        }
                        GDALClose(hReopen);
                    }
                }

                // Clean up any label/image products the driver may have
                // written alongside the primary file.
                VSIUnlink(pszOut);
                VSIUnlink("/vsimem/out_isis3.cub");
                VSIUnlink("/vsimem/out_isis3.img");
            }
        }

        GDALClose(hSrcDS);
    }

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/test.tar");
    return 0;
}