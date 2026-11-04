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
    // Keep the reference harness's bytes->API mapping: the whole input is the
    // in-memory tar that /vsitar/ unpacks, with "in" as the source dataset.
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)), size, FALSE);
    if (fp)
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hSrcDS = GDALOpen("/vsitar//vsimem/test.tar/in", GA_ReadOnly);

    if (hSrcDS != nullptr)
    {
        GDALDataset* poSrcDS = reinterpret_cast<GDALDataset*>(hSrcDS);

        // Guard against huge rasters that make translate enormously slow / OOM.
        const int nXSize = poSrcDS->GetRasterXSize();
        const int nYSize = poSrcDS->GetRasterYSize();
        const int nBands = poSrcDS->GetRasterCount();

        vsi_l_offset nPixels =
            static_cast<vsi_l_offset>(nXSize) * nYSize;

        if (nXSize > 0 && nYSize > 0 && nBands > 0 &&
            nPixels <= 1000000 && nBands <= 16)
        {
            // Route the SAME parsed source state into the ISIS3 WRITE path,
            // which the generic translate fuzzer never does. This drives
            // ISIS3Dataset::BuildLabel() -> CPLJsonObject::operator[]/insert/
            // add/operator= -- the uncovered route-ins behind the crash frame.
            char** papszArgv = nullptr;
            papszArgv = CSLAddString(papszArgv, "-of");
            papszArgv = CSLAddString(papszArgv, "ISIS3");
            papszArgv = CSLAddString(papszArgv, "-limit_outsize");
            papszArgv = CSLAddString(papszArgv, "1000000");

            GDALTranslateOptions* psOptions =
                GDALTranslateOptionsNew(papszArgv, nullptr);

            if (psOptions)
            {
                const char* pszOut = "/vsimem/out.lbl";
                int bError = FALSE;
                GDALDatasetH hOutDS = GDALTranslate(
                    pszOut, hSrcDS, psOptions, &bError);

                if (hOutDS != nullptr)
                {
                    GDALDataset* poOutDS =
                        reinterpret_cast<GDALDataset*>(hOutDS);

                    // [oracle:isis3-roundtrip-geometry] A correct writer must
                    // preserve the raster geometry it was handed. No sanitizer
                    // checks this; a fix that merely suppresses the OOB read in
                    // BuildLabel while mangling dimensions would slip past ASan
                    // but not this relation.
                    const int oX = poOutDS->GetRasterXSize();
                    const int oY = poOutDS->GetRasterYSize();
                    const int oB = poOutDS->GetRasterCount();

                    if (oX != nXSize || oY != nYSize || oB != nBands)
                    {
                        fprintf(stderr,
                            "[oracle:isis3-roundtrip-geometry] "
                            "in=%dx%dx%d out=%dx%dx%d\n",
                            nXSize, nYSize, nBands, oX, oY, oB);
                        std::abort();
                    }

                    GDALClose(hOutDS);
                }

                GDALTranslateOptionsFree(psOptions);
            }

            CSLDestroy(papszArgv);

            // Clean up any artefacts the writer left in /vsimem.
            VSIUnlink("/vsimem/out.lbl");
            VSIUnlink("/vsimem/out.cub");
            VSIUnlink("/vsimem/out.IMG");
        }

        GDALClose(hSrcDS);
    }

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/test.tar");

    return 0;
}