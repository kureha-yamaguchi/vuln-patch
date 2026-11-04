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
    // Keep the reference harness's bytes->API mapping: the whole PoC is a
    // tar archive dropped into /vsimem, opened through /vsitar//vsimem.
    // The PoC's "in" member is an ISIS3-style raster; here we additionally
    // drive the *write* path (GDALCreateCopy into the ISIS3 driver), which
    // reaches ISIS3Dataset::BuildLabel() and the CPLJsonObject tree
    // (operator[], insert, add, operator=) -- a route no accepted harness
    // takes.

    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)), size, FALSE);
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hSrcDS = GDALOpen("/vsitar//vsimem/test.tar/in", GA_ReadOnly);
    if (hSrcDS != nullptr)
    {
        // Bound the raster size so we don't blow memory/time.
        int nXSize = GDALGetRasterXSize(hSrcDS);
        int nYSize = GDALGetRasterYSize(hSrcDS);
        int nBands = GDALGetRasterCount(hSrcDS);

        if (nXSize > 0 && nYSize > 0 && nBands > 0 &&
            static_cast<long long>(nXSize) * nYSize <= 1000000LL &&
            nBands <= 16)
        {
            GDALDriverH hDrv = GDALGetDriverByName("ISIS3");
            if (hDrv != nullptr)
            {
                // Build creation options that feed the ISIS3 label builder.
                // These are drawn from a few input bytes so the fuzzer can
                // vary the label-generation path; each exercises a different
                // branch of BuildLabel() / the CPLJsonObject assembly.
                char** papszOptions = nullptr;

                unsigned char sel = (size > 0) ? data[0] : 0;

                // DATA_LOCATION influences how detached/attached labels and
                // the JSON object tree are constructed.
                switch (sel & 0x03)
                {
                    case 0: papszOptions = CSLSetNameValue(papszOptions, "DATA_LOCATION", "LABEL"); break;
                    case 1: papszOptions = CSLSetNameValue(papszOptions, "DATA_LOCATION", "EXTERNAL"); break;
                    case 2: papszOptions = CSLSetNameValue(papszOptions, "DATA_LOCATION", "GEOTIFF"); break;
                    default: break; // leave default
                }

                if (sel & 0x04)
                    papszOptions = CSLSetNameValue(papszOptions, "USE_SRC_LABEL", "YES");
                else
                    papszOptions = CSLSetNameValue(papszOptions, "USE_SRC_LABEL", "NO");

                if (sel & 0x08)
                    papszOptions = CSLSetNameValue(papszOptions, "USE_SRC_MAPPING", "YES");

                if (sel & 0x10)
                    papszOptions = CSLSetNameValue(papszOptions, "USE_SRC_HISTORY", "YES");

                if (sel & 0x20)
                    papszOptions = CSLSetNameValue(papszOptions, "ADD_GDAL_HISTORY", "YES");

                // Drive the real write path into the ISIS3 driver: this is
                // what invokes ISIS3Dataset::BuildLabel() and the
                // CPLJsonObject operator[]/insert/add/operator= machinery.
                GDALDatasetH hOutDS = GDALCreateCopy(
                    hDrv, "/vsimem/out.lbl", hSrcDS, FALSE,
                    papszOptions, nullptr, nullptr);

                if (hOutDS != nullptr)
                {
                    // Exercise the fully-built label/metadata on the output
                    // dataset (reads back the JSON-derived metadata).
                    char** papszMDList = GDALGetMetadataDomainList(hOutDS);
                    if (papszMDList != nullptr)
                    {
                        for (char** p = papszMDList; *p != nullptr; ++p)
                            (void)GDALGetMetadata(hOutDS, *p);
                        CSLDestroy(papszMDList);
                    }
                    (void)GDALGetMetadata(hOutDS, nullptr);

                    GDALClose(hOutDS);
                }

                CSLDestroy(papszOptions);
                VSIUnlink("/vsimem/out.lbl");
                VSIUnlink("/vsimem/out.cub");
                VSIUnlink("/vsimem/out.tif");
            }
        }

        GDALClose(hSrcDS);
    }

    CPLPopErrorHandler();
    VSIUnlink("/vsimem/test.tar");
    return 0;
}