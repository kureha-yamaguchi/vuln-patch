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
    GDALAllRegister();
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // Keep the reference harness's bytes->API mapping: the PoC is a
    // FUZZER_FRIENDLY_ARCHIVE / tar placed at /vsimem/test.tar, with the
    // raster payload at the "/in" member. The anchored parse path is reached
    // by GDALOpen on that member.
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)), size, FALSE);
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hSrcDS = GDALOpen("/vsitar//vsimem/test.tar/in", GA_ReadOnly);

    if (hSrcDS != nullptr)
    {
        // NEW ROUTE: instead of a generic translate, drive the opened source
        // through the ISIS3 *writer*. Creating an ISIS3 output forces
        // ISIS3Dataset::BuildLabel() and the CPLJsonObject tree construction
        // (insert / operator[] / operator= / add) that sit at the head of the
        // reachable region, a path the open-only translate harness never takes.
        //
        // Bound the output size so a huge/garbage source raster can't make
        // GDALCreateCopy allocate unboundedly before we ever reach BuildLabel.
        int nBands = GDALGetRasterCount(hSrcDS);
        int nXSize = GDALGetRasterXSize(hSrcDS);
        int nYSize = GDALGetRasterYSize(hSrcDS);

        // Only attempt the write if the raster geometry is sane; otherwise
        // still exercise BuildLabel via a translate into ISIS3 in memory with
        // explicit small output dimensions.
        bool bReasonable =
            nXSize > 0 && nYSize > 0 && nBands >= 0 &&
            static_cast<vsi_l_offset>(nXSize) * nYSize <= 4000000;

        GDALDriverH hDrv = GDALGetDriverByName("ISIS3");
        if (hDrv != nullptr)
        {
            const char* pszOut = "/vsimem/out.lbl";

            if (bReasonable)
            {
                // Direct writer route: GDALCreateCopy -> ISIS3 create ->
                // BuildLabel -> CPLJsonObject tree.
                GDALDatasetH hOutDS = GDALCreateCopy(
                    hDrv, pszOut, hSrcDS, FALSE, nullptr, nullptr, nullptr);
                if (hOutDS != nullptr)
                    GDALClose(hOutDS);
                VSIUnlink(pszOut);
            }
            else
            {
                // Geometry not directly copyable: go through GDALTranslate so
                // its subsetting produces a small raster, then let the ISIS3
                // writer build the label from it.
                char** papszArgv = nullptr;
                papszArgv = CSLAddString(papszArgv, "-of");
                papszArgv = CSLAddString(papszArgv, "ISIS3");
                papszArgv = CSLAddString(papszArgv, "-outsize");
                papszArgv = CSLAddString(papszArgv, "16");
                papszArgv = CSLAddString(papszArgv, "16");
                papszArgv = CSLAddString(papszArgv, "-limit_outsize");
                papszArgv = CSLAddString(papszArgv, "1000000");

                GDALTranslateOptions* psOptions =
                    GDALTranslateOptionsNew(papszArgv, nullptr);
                if (psOptions != nullptr)
                {
                    int bUsageError = FALSE;
                    GDALDatasetH hOutDS = GDALTranslate(
                        pszOut, hSrcDS, psOptions, &bUsageError);
                    if (hOutDS != nullptr)
                        GDALClose(hOutDS);
                    GDALTranslateOptionsFree(psOptions);
                    VSIUnlink(pszOut);
                }
                CSLDestroy(papszArgv);
            }
        }

        GDALClose(hSrcDS);
    }

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/test.tar");

    return 0;
}