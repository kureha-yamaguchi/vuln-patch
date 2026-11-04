/******************************************************************************
 * ISIS3 / CPLJsonObject sibling-bug harness.
 *
 * Root cause under study: the ISIS3 driver's internal CPLJsonObject tree
 * (gdal/frmts/pds/isis3dataset.cpp) is built up during label parsing on open
 * and re-serialised during BuildLabel() on create/translate. The original
 * crash was deep recursion / fake-stack overflow while constructing these
 * nested JSON objects from an attacker-controlled label.
 *
 * The original set already reached the crash through the plain GDALOpen ->
 * translate path. To add new evidence we:
 *   (a) keep the exact PoC bytes->API mapping of the reference harness
 *       (VSIFileFromMemBuffer of the raw buffer, opened as a tar member),
 *   (b) drive the SAME parsed ISIS3 state through a DIFFERENT call sequence:
 *       instead of only translating, we round-trip the dataset through the
 *       ISIS3 *creation* path (-of ISIS3), which forces ISIS3Dataset::BuildLabel()
 *       and the CPLJsonObject insert/add/operator[]/operator= route-ins that
 *       the plain translate path does not exercise, then re-open and re-translate
 *       the produced file so the label tree is parsed a second time.
 *   (c) add a metamorphic oracle on the geotransform: translating a dataset to
 *       ISIS3 and back must preserve raster dimensions for any correct
 *       implementation; a mismatch is reported via a tagged [oracle:] abort.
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

static void cleanup_vsimem()
{
    VSIUnlink("/vsimem/test.tar");
    VSIUnlink("/vsimem/out.lbl");
    VSIUnlink("/vsimem/out.cub");
    VSIUnlink("/vsimem/out2.lbl");
    VSIUnlink("/vsimem/out2.cub");
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *buf, size_t len)
{
    // Same bytes->API mapping as the reference harness: the raw buffer becomes
    // the tar container, and "in" is the source member GDALOpen reads.
    VSILFILE* fp = VSIFileFromMemBuffer( "/vsimem/test.tar",
            reinterpret_cast<GByte*>(const_cast<uint8_t*>(buf)), len, FALSE );
    if( fp != NULL )
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hSrcDS = GDALOpen( "/vsitar//vsimem/test.tar/in", GA_ReadOnly );
    if( hSrcDS == NULL )
    {
        CPLPopErrorHandler();
        cleanup_vsimem();
        return 0;
    }

    GDALDataset* poSrcDS = reinterpret_cast<GDALDataset*>(hSrcDS);
    const int nSrcX = poSrcDS->GetRasterXSize();
    const int nSrcY = poSrcDS->GetRasterYSize();
    const int nSrcBands = poSrcDS->GetRasterCount();

    // Guard against pathological sizes so we don't spend the whole budget on a
    // single huge allocation, and so the create path is actually feasible.
    const double dfPix = static_cast<double>(nSrcX) * nSrcY *
                         (nSrcBands > 0 ? nSrcBands : 1);
    const bool bSmallEnough = (nSrcX > 0 && nSrcY > 0 && nSrcBands > 0 &&
                               dfPix <= 1000000.0);

    if( bSmallEnough )
    {
        // DIVERGENCE FROM REFERENCE HARNESS:
        // force the ISIS3 *write* path (BuildLabel -> CPLJsonObject insert/add/
        // operator[]/operator=) by translating to the ISIS3 driver. The label
        // tree carried from the parsed source is re-serialised here, a route-in
        // the plain translate path never takes.
        char** papszArgv = NULL;
        papszArgv = CSLAddString(papszArgv, "-of");
        papszArgv = CSLAddString(papszArgv, "ISIS3");
        papszArgv = CSLAddString(papszArgv, "-limit_outsize");
        papszArgv = CSLAddString(papszArgv, "1000000");

        GDALTranslateOptions* psOptions =
            GDALTranslateOptionsNew(papszArgv, NULL);
        if( psOptions )
        {
            int bUsageError = FALSE;
            GDALDatasetH hOutDS = GDALTranslate("/vsimem/out.lbl", hSrcDS,
                                                psOptions, &bUsageError);
            GDALTranslateOptionsFree(psOptions);

            if( hOutDS != NULL )
            {
                GDALDataset* poOutDS =
                    reinterpret_cast<GDALDataset*>(hOutDS);
                const int nOutX = poOutDS->GetRasterXSize();
                const int nOutY = poOutDS->GetRasterYSize();
                const int nOutBands = poOutDS->GetRasterCount();

                // METAMORPHIC ORACLE: dimensions must be preserved across an
                // ISIS3 write performed by BuildLabel(). No sanitizer checks
                // this; it catches a fix that silently corrupts the label.
                if( nOutX != nSrcX || nOutY != nSrcY || nOutBands != nSrcBands )
                {
                    fprintf(stderr,
                            "[oracle:isis3_dims] src=%dx%dx%d out=%dx%dx%d\n",
                            nSrcX, nSrcY, nSrcBands,
                            nOutX, nOutY, nOutBands);
                    std::abort();
                }

                GDALClose(hOutDS);

                // Re-open the freshly written ISIS3 label so its CPLJsonObject
                // tree is parsed a SECOND time (re-entrant construction of the
                // same region), then translate it to ISIS3 once more to drive
                // BuildLabel a second time on an independently-built tree.
                GDALDatasetH hReopen =
                    GDALOpen("/vsimem/out.lbl", GA_ReadOnly);
                if( hReopen != NULL )
                {
                    char** papszArgv2 = NULL;
                    papszArgv2 = CSLAddString(papszArgv2, "-of");
                    papszArgv2 = CSLAddString(papszArgv2, "ISIS3");
                    papszArgv2 = CSLAddString(papszArgv2, "-limit_outsize");
                    papszArgv2 = CSLAddString(papszArgv2, "1000000");
                    GDALTranslateOptions* psOptions2 =
                        GDALTranslateOptionsNew(papszArgv2, NULL);
                    if( psOptions2 )
                    {
                        int bErr2 = FALSE;
                        GDALDatasetH hOut2 =
                            GDALTranslate("/vsimem/out2.lbl", hReopen,
                                          psOptions2, &bErr2);
                        GDALTranslateOptionsFree(psOptions2);

                        if( hOut2 != NULL )
                        {
                            GDALDataset* poOut2 =
                                reinterpret_cast<GDALDataset*>(hOut2);

                            // IDEMPOTENCE ORACLE: ISIS3 -> ISIS3 round-trip
                            // must keep dimensions stable.
                            if( poOut2->GetRasterXSize() != nOutX ||
                                poOut2->GetRasterYSize() != nOutY ||
                                poOut2->GetRasterCount() != nOutBands )
                            {
                                fprintf(stderr,
                                    "[oracle:isis3_roundtrip] "
                                    "round1=%dx%dx%d round2=%dx%dx%d\n",
                                    nOutX, nOutY, nOutBands,
                                    poOut2->GetRasterXSize(),
                                    poOut2->GetRasterYSize(),
                                    poOut2->GetRasterCount());
                                std::abort();
                            }
                            GDALClose(hOut2);
                        }
                    }
                    CSLDestroy(papszArgv2);
                    GDALClose(hReopen);
                }
            }
        }
        CSLDestroy(papszArgv);
    }

    GDALClose(hSrcDS);

    CPLPopErrorHandler();
    cleanup_vsimem();
    return 0;
}