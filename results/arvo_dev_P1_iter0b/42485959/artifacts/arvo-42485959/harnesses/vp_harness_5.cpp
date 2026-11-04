/******************************************************************************
 * Sibling-bug harness for GDAL ISIS3 driver JSON label build path.
 *
 * Root cause under study: CPLJsonObject construction / label building in
 * frmts/pds/isis3dataset.cpp is reachable from the public GDAL API via
 * GDALTranslate / GDALCreateCopy into the ISIS3 driver.  The recorded PoC
 * drives /vsitar//vsimem/test.tar/in through the generic translate path.
 *
 * This harness keeps the same bytes->API mapping as the reference harness
 * (raw buffer -> /vsimem tar), but DIVERGES: instead of a generic translate,
 * it explicitly asks the ISIS3 driver to CreateCopy the source dataset,
 * which forces ISIS3Dataset::BuildLabel() (and therefore the CPLJsonObject
 * insert / operator[] / add / operator= family) to run on attacker shaped
 * metadata.  That is a different entry path into the touched region than the
 * one the original crash walked.
 *
 * Additionally it adds metamorphic oracles that no sanitizer performs:
 * a dataset that successfully round-trips through the ISIS3 driver must
 * preserve its basic geometry (band count / x / y).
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
    // Keep output rasters small to avoid OOM/timeout.
    CPLSetConfigOption("GDAL_LIMIT_OUTSIZE", "1000000");
    GDALAllRegister();
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // Same bytes->API mapping as the reference harness: raw buffer is a tar
    // in /vsimem, the source dataset lives at /vsitar//vsimem/test.tar/in.
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        size, FALSE);
    if( fp != nullptr )
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hSrcDS = GDALOpen("/vsitar//vsimem/test.tar/in", GA_ReadOnly);
    if( hSrcDS != nullptr )
    {
        int nBands = GDALGetRasterCount(hSrcDS);
        int nXSize = GDALGetRasterXSize(hSrcDS);
        int nYSize = GDALGetRasterYSize(hSrcDS);

        // Bound the work: refuse to run the copy on absurd geometries so we
        // don't just report OOM (that is not the sibling bug we're after).
        bool bReasonable = (nBands >= 0 && nBands <= 16 &&
                            nXSize >= 0 && nXSize <= 4096 &&
                            nYSize >= 0 && nYSize <= 4096 &&
                            (static_cast<vsi_l_offset>(nXSize) * nYSize *
                             (nBands ? nBands : 1)) <= 1000000ULL);

        GDALDriverH hISIS3 = GDALGetDriverByName("ISIS3");
        if( hISIS3 != nullptr && bReasonable )
        {
            // Drive directly into ISIS3Dataset::CreateCopy -> BuildLabel,
            // which exercises the CPLJsonObject insert/operator[]/add/operator=
            // family on the source dataset's (fuzzed) metadata.  This is a
            // different route into the touched region than the generic
            // translate path the original crash used.
            const char* pszOut = "/vsimem/out_isis3.lbl";

            char** papszCreateOpts = nullptr;
            papszCreateOpts = CSLAddString(papszCreateOpts, "LABELING_METHOD=ATTACHED");

            GDALDatasetH hOutDS = GDALCreateCopy(
                hISIS3, pszOut, hSrcDS,
                /*bStrict=*/FALSE,
                papszCreateOpts,
                /*pfnProgress=*/nullptr,
                /*pProgressData=*/nullptr);

            CSLDestroy(papszCreateOpts);

            if( hOutDS != nullptr )
            {
                int nOutBands = GDALGetRasterCount(hOutDS);
                int nOutX = GDALGetRasterXSize(hOutDS);
                int nOutY = GDALGetRasterYSize(hOutDS);

                // Metamorphic oracle: a successful ISIS3 CreateCopy must
                // preserve the fundamental raster geometry.  Any correct
                // implementation keeps band count and dimensions identical.
                // A fix that only silences the ASan symptom but corrupts the
                // label-build state could still produce a mis-sized output,
                // which no sanitizer would flag.
                if( nOutBands != nBands )
                {
                    fprintf(stderr,
                        "[oracle:isis3-bandcount] CreateCopy changed band count "
                        "in=%d out=%d\n", nBands, nOutBands);
                    std::abort();
                }
                if( nOutX != nXSize || nOutY != nYSize )
                {
                    fprintf(stderr,
                        "[oracle:isis3-geometry] CreateCopy changed geometry "
                        "in=%dx%d out=%dx%d\n",
                        nXSize, nYSize, nOutX, nOutY);
                    std::abort();
                }

                GDALClose(hOutDS);

                // Re-open the freshly written ISIS3 label and build its label
                // state again (re-entrant use of the JSON object path).
                GDALDatasetH hReopen = GDALOpen(pszOut, GA_ReadOnly);
                if( hReopen != nullptr )
                {
                    int nReBands = GDALGetRasterCount(hReopen);
                    if( nReBands != nOutBands )
                    {
                        fprintf(stderr,
                            "[oracle:isis3-roundtrip] reopen band count differs "
                            "written=%d reopened=%d\n", nOutBands, nReBands);
                        std::abort();
                    }
                    GDALClose(hReopen);
                }
            }

            VSIUnlink(pszOut);
            // ISIS3 may write a sidecar .cub for detached data; clean up.
            VSIUnlink("/vsimem/out_isis3.cub");
        }

        GDALClose(hSrcDS);
    }

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/test.tar");

    return 0;
}