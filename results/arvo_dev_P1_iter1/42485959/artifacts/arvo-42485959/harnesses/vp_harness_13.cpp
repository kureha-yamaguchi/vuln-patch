/******************************************************************************
 * Variant-analysis harness for the ISIS3 driver JSON-label code path.
 *
 * Root cause (from the crash report): the ISIS3 driver's label handling
 * (CPLJsonObject construction/insert/operator[]/BuildLabel) is reached
 * through GDALOpen on an ISIS3-shaped dataset.  The original symptom is a
 * stack-exhaustion style ASAN assert reached by driving the driver blindly.
 *
 * This harness keeps the PoC's bytes->API mapping (tar-in-/vsimem, "in"
 * member opened as a dataset) so the recorded seed stays valid, but instead
 * of GDALTranslate it drives the ISIS3 driver's *write/BuildLabel* and
 * *metadata* side of the region, and the CreateCopy sibling entry point,
 * and adds a metamorphic oracle on the label round-trip.  This produces a
 * different call stack into the touched region than the generic translate
 * path and can fire a tagged oracle where no sanitizer does.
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
    // Keep generated rasters tiny to avoid OOM/timeout while still exercising
    // the label builder.
    CPLSetConfigOption("GDAL_CACHEMAX", "16");
    GDALAllRegister();
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // ---- Same bytes->API mapping as the reference harness (anchor) --------
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        static_cast<vsi_l_offset>(size), FALSE);
    if (fp != nullptr)
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // ---- EXPLORE BEFORE ANCHOR -------------------------------------------
    // Open the "in" member exactly like the PoC expects, but route it through
    // the ISIS3 driver's write/BuildLabel side (CreateCopy) and metadata
    // queries rather than the generic GDALTranslate used by the reference
    // target.  This drives CPLJsonObject / BuildLabel along a different stack.
    GDALDatasetH hSrcDS = GDALOpen("/vsitar//vsimem/test.tar/in", GA_ReadOnly);

    if (hSrcDS != nullptr)
    {
        GDALDataset* poSrcDS = static_cast<GDALDataset*>(hSrcDS);

        // --- Query path: touches driver metadata assembly, which on ISIS3
        //     flows through the CPLJsonObject label representation. ---------
        const int nBands = poSrcDS->GetRasterCount();
        const int nXSize = poSrcDS->GetRasterXSize();
        const int nYSize = poSrcDS->GetRasterYSize();

        // Metamorphic oracle (id=geom-consistency): a dataset that reports
        // raster bands must report a non-degenerate geometry; any correct
        // driver keeps these in agreement.  This catches a label/metadata
        // desync that no sanitizer would flag.
        if (nBands > 0 && (nXSize <= 0 || nYSize <= 0))
        {
            fprintf(stderr,
                    "[oracle:geom-consistency] bands=%d but size=%dx%d\n",
                    nBands, nXSize, nYSize);
            std::abort();
        }

        // Force metadata materialisation (ISIS3 builds its JSON label here).
        char** papszMD = poSrcDS->GetMetadata("json:ISIS3");
        (void)papszMD;
        poSrcDS->GetMetadata(nullptr);
        poSrcDS->GetMetadataDomainList();

        // Bound the output size to avoid resource blowups while still
        // exercising the CreateCopy -> BuildLabel path.
        const bool bSane = nBands > 0 && nBands < 16 &&
                           nXSize > 0 && nXSize < 256 &&
                           nYSize > 0 && nYSize < 256 &&
                           static_cast<vsi_l_offset>(nBands) * nXSize * nYSize
                               < 1000000;

        if (bSane)
        {
            GDALDriverH hISIS3 = GDALGetDriverByName("ISIS3");
            if (hISIS3 != nullptr)
            {
                // --- ANCHOR-ADJACENT ENTRY POINT: CreateCopy into the ISIS3
                //     driver.  This is the write side that calls
                //     ISIS3Dataset::BuildLabel() and hence the CPLJsonObject
                //     machinery named in the crash, via a path the generic
                //     translate target never takes. --------------------------
                const char* pszOut = "/vsimem/out.lbl";
                char** papszCreateOpts = nullptr;
                papszCreateOpts =
                    CSLAddString(papszCreateOpts, "DATA_LOCATION=LABEL");

                GDALDatasetH hOutDS = GDALCreateCopy(
                    hISIS3, pszOut, hSrcDS, FALSE,
                    papszCreateOpts, nullptr, nullptr);

                CSLDestroy(papszCreateOpts);

                if (hOutDS != nullptr)
                {
                    // Re-open the freshly written label: metamorphic
                    // round-trip of BuildLabel's output.
                    GDALDataset* poOut = static_cast<GDALDataset*>(hOutDS);
                    const int nOutBands = poOut->GetRasterCount();
                    const int nOutX = poOut->GetRasterXSize();
                    const int nOutY = poOut->GetRasterYSize();

                    // Oracle (id=createcopy-roundtrip): CreateCopy must
                    // preserve raster dimensions.  A label builder that
                    // emitted inconsistent dimensions (the kind of corruption
                    // the JSON-object bug could cause) is detected here.
                    if (nOutBands != nBands || nOutX != nXSize ||
                        nOutY != nYSize)
                    {
                        fprintf(stderr,
                                "[oracle:createcopy-roundtrip] "
                                "in=%dx%dx%d out=%dx%dx%d\n",
                                nBands, nXSize, nYSize,
                                nOutBands, nOutX, nOutY);
                        std::abort();
                    }

                    GDALClose(hOutDS);
                }

                VSIUnlink(pszOut);
                VSIUnlink("/vsimem/out.cub");
                VSIUnlink("/vsimem/out.img");
            }
        }

        GDALClose(hSrcDS);
    }

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/test.tar");
    return 0;
}