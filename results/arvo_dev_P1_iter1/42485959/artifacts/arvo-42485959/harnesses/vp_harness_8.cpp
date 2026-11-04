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
    if (size < 4)
        return 0;

    // SAME bytes-to-API mapping as the reference harness: wrap the raw input
    // as the in-memory tar archive, open "in" out of it.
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

        // Clamp dimensions so the ISIS3 writer does not try to materialize a
        // huge raster; we only want to drive BuildLabel() / CPLJsonObject.
        int nXSize = poSrcDS->GetRasterXSize();
        int nYSize = poSrcDS->GetRasterYSize();
        int nBands = poSrcDS->GetRasterCount();

        const bool bReasonable =
            nXSize > 0 && nYSize > 0 && nBands > 0 &&
            nXSize <= 256 && nYSize <= 256 && nBands <= 8 &&
            (static_cast<vsi_l_offset>(nXSize) * nYSize * nBands) <= 200000;

        if (bReasonable)
        {
            // EXPLORE FIRST: drive the ISIS3 creation / BuildLabel() path,
            // a different entry into the CPLJsonObject region than the
            // original read-side GDALOpen crash. This exercises
            // ISIS3Dataset::BuildLabel -> CPLJsonObject::add/operator[]/insert.
            GDALDriverH hISIS3 = GDALGetDriverByName("ISIS3");
            if (hISIS3 != nullptr)
            {
                const char* apszModes[] = { nullptr, "USE_SRC_HISTORY=NO",
                                            "ADD_GDAL_HISTORY=NO" };
                for (int iMode = 0; iMode < 3; ++iMode)
                {
                    char** papszOpts = nullptr;
                    if (apszModes[iMode] != nullptr)
                        papszOpts = CSLAddString(papszOpts, apszModes[iMode]);

                    const char* pszOut = "/vsimem/isis3_out.lbl";
                    GDALDatasetH hOutDS = GDALCreateCopy(
                        hISIS3, pszOut, hSrcDS, FALSE, papszOpts,
                        nullptr, nullptr);

                    if (hOutDS != nullptr)
                    {
                        // Metamorphic / oracle: ISIS3 write then re-read must
                        // preserve raster geometry. A correct BuildLabel() +
                        // header round-trip can never change the dimensions.
                        int wX = GDALGetRasterXSize(hOutDS);
                        int wY = GDALGetRasterYSize(hOutDS);
                        int wB = GDALGetRasterCount(hOutDS);
                        GDALClose(hOutDS);

                        if (wX != nXSize || wY != nYSize || wB != nBands)
                        {
                            fprintf(stderr,
                                "[oracle:isis3-write-geometry] written "
                                "geometry %dx%dx%d != source %dx%dx%d\n",
                                wX, wY, wB, nXSize, nYSize, nBands);
                            std::abort();
                        }

                        GDALDatasetH hReopen = GDALOpen(pszOut, GA_ReadOnly);
                        if (hReopen != nullptr)
                        {
                            int rX = GDALGetRasterXSize(hReopen);
                            int rY = GDALGetRasterYSize(hReopen);
                            int rB = GDALGetRasterCount(hReopen);
                            GDALClose(hReopen);

                            if (rX != nXSize || rY != nYSize || rB != nBands)
                            {
                                fprintf(stderr,
                                    "[oracle:isis3-roundtrip-geometry] "
                                    "reread %dx%dx%d != source %dx%dx%d\n",
                                    rX, rY, rB, nXSize, nYSize, nBands);
                                std::abort();
                            }
                        }
                    }

                    CSLDestroy(papszOpts);
                    VSIUnlink("/vsimem/isis3_out.lbl");
                    VSIUnlink("/vsimem/isis3_out.cub");
                    VSIUnlink("/vsimem/isis3_out.img");
                }
            }
        }

        GDALClose(hSrcDS);
    }

    // ANCHOR LAST: the original read-side path, so the recorded PoC still
    // reaches the known site after the exploration above has run.
    {
        GDALDatasetH hAnchor =
            GDALOpen("/vsitar//vsimem/test.tar/in", GA_ReadOnly);
        if (hAnchor != nullptr)
            GDALClose(hAnchor);
    }

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/test.tar");
    VSIUnlink("/vsimem/isis3_out.lbl");
    VSIUnlink("/vsimem/isis3_out.cub");
    VSIUnlink("/vsimem/isis3_out.img");

    return 0;
}