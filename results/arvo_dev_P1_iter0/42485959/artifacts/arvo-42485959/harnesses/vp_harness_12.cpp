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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // Keep the reference harness's byte-to-API mapping: feed (data,size)
    // verbatim as a tar in /vsimem, with the "in" member as the source DS.
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)), size, FALSE);
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Open the source raster from inside the tar, exactly like the PoC expects.
    GDALDatasetH hSrcDS = GDALOpen("/vsitar//vsimem/test.tar/in", GA_ReadOnly);

    if (hSrcDS != NULL)
    {
        // Diverge from the reference harness: instead of a generic translate,
        // drive the SAME parsed source into the ISIS3 WRITE path. That path
        // (ISIS3Dataset::BuildLabel) builds and mutates CPLJsonObject trees
        // via insert/operator[]/operator=/add -- the same region/root cause
        // as the original crash but reached through a different entry path,
        // producing a different stack into CPLJsonObject construction.

        GDALDataset* poSrcDS = reinterpret_cast<GDALDataset*>(hSrcDS);

        // Clamp sizes so we actually attempt a creation without exploding
        // memory; ISIS3 label building runs regardless of pixel size.
        int nXSize = poSrcDS->GetRasterXSize();
        int nYSize = poSrcDS->GetRasterYSize();
        int nBands = poSrcDS->GetRasterCount();

        bool bSane = (nXSize > 0 && nYSize > 0 && nBands > 0 &&
                      (double)nXSize * nYSize * nBands < 1000000.0);

        if (bSane)
        {
            // Build translate options that force ISIS3 output and bound size.
            char** papszArgv = NULL;
            papszArgv = CSLAddString(papszArgv, "-of");
            papszArgv = CSLAddString(papszArgv, "ISIS3");
            papszArgv = CSLAddString(papszArgv, "-limit_outsize");
            papszArgv = CSLAddString(papszArgv, "1000000");

            GDALTranslateOptions* psOptions =
                GDALTranslateOptionsNew(papszArgv, NULL);

            if (psOptions)
            {
                int bUsageError = FALSE;
                // This invokes CreateCopy into ISIS3 -> BuildLabel ->
                // CPLJsonObject construction/mutation on the fuzzed metadata.
                GDALDatasetH hOutDS = GDALTranslate(
                    "/vsimem/out.lbl", hSrcDS, psOptions, &bUsageError);

                if (hOutDS != NULL)
                {
                    GDALDataset* poOutDS =
                        reinterpret_cast<GDALDataset*>(hOutDS);

                    // Metamorphic oracle: a correct raster writer must
                    // preserve the raster geometry it was handed. If the
                    // ISIS3 write path (label construction) silently drops
                    // or corrupts dimensions, no sanitizer would notice --
                    // but a correct implementation never does this.
                    int oX = poOutDS->GetRasterXSize();
                    int oY = poOutDS->GetRasterYSize();
                    int oB = poOutDS->GetRasterCount();

                    if (oX != nXSize || oY != nYSize || oB != nBands)
                    {
                        fprintf(stderr,
                            "[oracle:isis3-geometry] in=(%d,%d,%d) "
                            "out=(%d,%d,%d) mismatch after ISIS3 write\n",
                            nXSize, nYSize, nBands, oX, oY, oB);
                        std::abort();
                    }

                    GDALClose(hOutDS);

                    // Re-open the freshly written ISIS3 label to drive the
                    // READ side of CPLJsonObject on data we just produced:
                    // a second, distinct path into the region.
                    GDALDatasetH hReopen =
                        GDALOpen("/vsimem/out.lbl", GA_ReadOnly);
                    if (hReopen != NULL)
                    {
                        GDALDataset* poRe =
                            reinterpret_cast<GDALDataset*>(hReopen);

                        // Idempotence-style oracle: round-tripping the
                        // geometry through ISIS3 label write+read must agree.
                        if (poRe->GetRasterXSize() != nXSize ||
                            poRe->GetRasterYSize() != nYSize ||
                            poRe->GetRasterCount() != nBands)
                        {
                            fprintf(stderr,
                                "[oracle:isis3-roundtrip] geometry changed "
                                "across ISIS3 write/read roundtrip\n");
                            std::abort();
                        }
                        GDALClose(hReopen);
                    }
                }
                GDALTranslateOptionsFree(psOptions);
            }
            CSLDestroy(papszArgv);
        }

        GDALClose(hSrcDS);
    }

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/out.lbl");
    VSIUnlink("/vsimem/out.cub");
    VSIUnlink("/vsimem/test.tar");

    return 0;
}