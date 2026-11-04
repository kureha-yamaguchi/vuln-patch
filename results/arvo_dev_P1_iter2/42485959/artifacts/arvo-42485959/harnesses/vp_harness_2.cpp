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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // Keep the reference harness bytes->API mapping: the (data,size) buffer
    // is laid into a /vsimem tar and the ISIS3 driver reads "in" from it.
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        size, FALSE);
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Bound output size to avoid runaway allocations in the write path.
    CPLSetConfigOption("GDAL_LIMIT_OUTSIZE", "1000000");

    GDALDatasetH hSrcDS = GDALOpen("/vsitar//vsimem/test.tar/in", GA_ReadOnly);
    if (hSrcDS != nullptr)
    {
        GDALDataset* poSrcDS = reinterpret_cast<GDALDataset*>(hSrcDS);

        // Clamp to sane sizes so the write path is exercised cheaply.
        int nXSize = poSrcDS->GetRasterXSize();
        int nYSize = poSrcDS->GetRasterYSize();
        int nBands = poSrcDS->GetRasterCount();

        bool bReasonable = (nXSize > 0 && nXSize <= 4096 &&
                            nYSize > 0 && nYSize <= 4096 &&
                            nBands >= 0 && nBands <= 16);

        if (bReasonable)
        {
            // NEW ROUTE: drive the source dataset through the ISIS3 *write*
            // path (CreateCopy), which invokes ISIS3Dataset::BuildLabel() and
            // the CPLJsonObject operator[]/insert/add machinery -- the
            // route-in functions no accepted harness reaches. The reference
            // harness only ever reads via GDALTranslate's generic driver,
            // never the ISIS3 writer.
            GDALDriverH hISIS3 = GDALGetDriverByName("ISIS3");
            if (hISIS3 != nullptr)
            {
                const char* apszOptions[] = { nullptr };

                // Primary write: default label construction.
                GDALDatasetH hOutDS = GDALCreateCopy(
                    hISIS3, "/vsimem/out1.lbl", hSrcDS,
                    FALSE, const_cast<char**>(apszOptions),
                    nullptr, nullptr);
                if (hOutDS != nullptr)
                    GDALClose(hOutDS);
                VSIUnlink("/vsimem/out1.lbl");
                VSIUnlink("/vsimem/out1.cub");

                // Secondary write: detached-label / external-filename mode,
                // a different path through BuildLabel's JSON assembly.
                char** papszCreate = nullptr;
                papszCreate = CSLAddString(papszCreate, "DATA_LOCATION=EXTERNAL");
                papszCreate = CSLAddString(papszCreate, "USE_SRC_LABEL=YES");

                GDALDatasetH hOutDS2 = GDALCreateCopy(
                    hISIS3, "/vsimem/out2.lbl", hSrcDS,
                    FALSE, papszCreate, nullptr, nullptr);
                if (hOutDS2 != nullptr)
                    GDALClose(hOutDS2);
                CSLDestroy(papszCreate);
                VSIUnlink("/vsimem/out2.lbl");
                VSIUnlink("/vsimem/out2.cub");

                // Tertiary write: ask for a GeoTIFF-backed cube, exercising
                // yet another branch of label building.
                char** papszCreate3 = nullptr;
                papszCreate3 = CSLAddString(papszCreate3, "DATA_LOCATION=GEOTIFF");
                GDALDatasetH hOutDS3 = GDALCreateCopy(
                    hISIS3, "/vsimem/out3.lbl", hSrcDS,
                    FALSE, papszCreate3, nullptr, nullptr);
                if (hOutDS3 != nullptr)
                    GDALClose(hOutDS3);
                CSLDestroy(papszCreate3);
                VSIUnlink("/vsimem/out3.lbl");
                VSIUnlink("/vsimem/out3.tif");
            }
        }

        GDALClose(hSrcDS);
    }

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/test.tar");
    return 0;
}