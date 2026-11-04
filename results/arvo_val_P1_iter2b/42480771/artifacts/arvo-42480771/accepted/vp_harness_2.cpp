#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_error.h"
#include "cpl_vsi.h"

#ifndef GRIB_MEM_FILENAME
#define GRIB_MEM_FILENAME "/vsimem/grib_loaddata_test"
#endif

extern "C" int LLVMFuzzerInitialize(int* argc, char*** argv);
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerInitialize(int* /*argc*/, char*** argv)
{
    const char* exe_path = (*argv)[0];
    CPLSetConfigOption("GDAL_DATA", CPLGetPath(exe_path));
    // Ensure unit normalisation branch (CPLTestBool / f_unit path) is exercised.
    CPLSetConfigOption("GRIB_NORMALIZE_UNITS", "YES");
    GDALAllRegister();
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0)
        return 0;

    // Keep the reference harness's bytes-to-API mapping: the raw (data,size)
    // buffer becomes the in-memory file content, no re-encoding, no prefix.
    VSILFILE* fp = VSIFileFromMemBuffer(
        GRIB_MEM_FILENAME,
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        static_cast<vsi_l_offset>(size),
        FALSE);
    if (fp == nullptr)
        return 0;
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Open specifically as a raster dataset. This takes the same route as the
    // anchor (GDALOpenEx -> GRIBDataset::Open -> ReadGribData at band-1 probe),
    // which on the vulnerable build already reproduces the gbits overflow.
    GDALDatasetH hDS = GDALOpenEx(GRIB_MEM_FILENAME,
                                  GDAL_OF_RASTER | GDAL_OF_READONLY,
                                  nullptr, nullptr, nullptr);

    if (hDS != nullptr)
    {
        // NEW ROUTE: drive the data a *second* time through the decoder via
        // GRIBRasterBand::LoadData() (reached by GDALRasterIO / block reads),
        // rather than only the one-shot Open-time probe path. LoadData calls
        // ReadGribData -> ReadGrib2Record -> g2_unpack7 -> simunpack -> gbits
        // along a different entry than GRIBDataset::Open uses.
        const int nBands = GDALGetRasterCount(hDS);
        const int nXSize = GDALGetRasterXSize(hDS);
        const int nYSize = GDALGetRasterYSize(hDS);

        for (int iBand = 1; iBand <= nBands; ++iBand)
        {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, iBand);
            if (hBand == nullptr)
                continue;

            // Bound the request so RasterIO is cheap but still forces a real
            // decode of the band data (which is what drives LoadData).
            int nReqX = nXSize;
            int nReqY = nYSize;
            if (nReqX < 1) nReqX = 1;
            if (nReqY < 1) nReqY = 1;
            if (nReqX > 256) nReqX = 256;
            if (nReqY > 256) nReqY = 256;

            // Read into a single pixel buffer; resampling from the full extent
            // still triggers the full band decode path on first access.
            double dfPixel = 0.0;
            CPLErr eErr = GDALRasterIO(hBand, GF_Read,
                                       0, 0, nReqX, nReqY,
                                       &dfPixel, 1, 1,
                                       GDT_Float64,
                                       0, 0);
            (void)eErr;

            // Also touch metadata that depends on the decoded message, which
            // exercises additional accessors around the decoded band state.
            (void)GDALGetRasterNoDataValue(hBand, nullptr);

            // Only need to drive one band through LoadData to open the route;
            // bail after the first to keep the harness fast.
            break;
        }

        GDALClose(hDS);
    }

    CPLPopErrorHandler();
    VSIUnlink(GRIB_MEM_FILENAME);
    return 0;
}