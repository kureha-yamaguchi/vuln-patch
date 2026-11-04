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
#define GRIB_MEM_FILENAME "/vsimem/grib_fuzz.grb"
#endif

extern "C" int LLVMFuzzerInitialize(int* argc, char*** argv);
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerInitialize(int* /*argc*/, char*** argv)
{
    const char* exe_path = (*argv)[0];
    CPLSetConfigOption("GDAL_DATA", CPLGetPath(exe_path));
    GDALAllRegister();
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0)
        return 0;

    // Write the fuzzed bytes verbatim to an in-memory file, exactly like the
    // reference harness maps (buf,len) -> a file the driver opens. No length
    // prefix, no re-encoding: the recorded GRIB PoC stays a valid seed.
    VSILFILE* fp = VSIFileFromMemBuffer(
        GRIB_MEM_FILENAME,
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        static_cast<vsi_l_offset>(size), FALSE);
    if (fp == nullptr)
        return 0;
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Force the GRIB driver to actually unpack the data (which drives
    // g2_getfld -> g2_unpack7 -> simunpack -> gbits) rather than only
    // probing headers.
    CPLSetConfigOption("GRIB_NORMALIZE_UNITS", "YES");

    // Primary anchor: open as a GDAL raster dataset. This routes the PoC
    // through GRIBDataset::Open -> ReadGribData -> ReadGrib2Record -> the
    // degrib/g2clib unpack chain named in the crash.
    const char* const apszDrivers[] = { "GRIB", nullptr };
    GDALDatasetH hDS = GDALOpenEx(GRIB_MEM_FILENAME,
                                  GDAL_OF_RASTER | GDAL_OF_READONLY,
                                  apszDrivers, nullptr, nullptr);

    if (hDS != nullptr)
    {
        // Explore: force band reads so that LoadData()/ReadGribData is
        // exercised for every band, re-entering the unpack path through a
        // different caller than Open's first-band probe.
        int nBands = GDALGetRasterCount(hDS);
        for (int b = 1; b <= nBands; ++b)
        {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, b);
            if (hBand == nullptr)
                continue;

            int nXSize = GDALGetRasterBandXSize(hBand);
            int nYSize = GDALGetRasterBandYSize(hBand);
            if (nXSize <= 0 || nYSize <= 0)
                continue;

            // Clamp to a small window to keep memory bounded while still
            // forcing a decode of raster data.
            int nReadX = nXSize > 256 ? 256 : nXSize;
            int nReadY = nYSize > 256 ? 256 : nYSize;

            size_t nBufSize = static_cast<size_t>(nReadX) *
                              static_cast<size_t>(nReadY) * sizeof(double);
            double* pBuf = static_cast<double*>(VSIMalloc(nBufSize));
            if (pBuf == nullptr)
                continue;

            GDALRasterIO(hBand, GF_Read, 0, 0, nReadX, nReadY,
                         pBuf, nReadX, nReadY, GDT_Float64, 0, 0);

            VSIFree(pBuf);
        }

        GDALClose(hDS);
    }

    CPLPopErrorHandler();
    VSIUnlink(GRIB_MEM_FILENAME);
    return 0;
}