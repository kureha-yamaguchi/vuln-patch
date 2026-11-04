#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_error.h"
#include "cpl_vsi.h"

#ifndef MEM_FILENAME
#define MEM_FILENAME "/vsimem/grib_test"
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

// Route into the GRIB g2clib unpacking region through the public raster API,
// then drive the band data through calls (ComputeRasterMinMax, block reads,
// repeated full-raster IO) that no accepted GRIB harness exercises, so that
// on the fixed build the whole harness runs and explores past the anchor.
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0)
        return 0;

    // Keep the reference harness's bytes->API mapping: raw bytes, no prefix.
    VSILFILE* fp = VSIFileFromMemBuffer(
        MEM_FILENAME,
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        static_cast<vsi_l_offset>(size), FALSE);
    if (fp == nullptr)
        return 0;
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Restrict to the GRIB driver to force this route.
    const char* const apszDrivers[] = { "GRIB", nullptr };

    GDALDatasetH hDS = GDALOpenEx(MEM_FILENAME, GDAL_OF_RASTER,
                                  apszDrivers, nullptr, nullptr);
    if (hDS != nullptr)
    {
        int nBands = GDALGetRasterCount(hDS);
        int nXSize = GDALGetRasterXSize(hDS);
        int nYSize = GDALGetRasterYSize(hDS);

        for (int iBand = 1; iBand <= nBands; ++iBand)
        {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, iBand);
            if (hBand == nullptr)
                continue;

            // --- New route 1: compute min/max forces full data unpack. ---
            double adfMinMax[2] = { 0.0, 0.0 };
            GDALComputeRasterMinMax(hBand, FALSE, adfMinMax);

            // --- New route 2: block read of the first block. ---
            int nBlockXSize = 0, nBlockYSize = 0;
            GDALGetBlockSize(hBand, &nBlockXSize, &nBlockYSize);

            GDALDataType eDT = GDALGetRasterDataType(hBand);
            int nDTSize = GDALGetDataTypeSize(eDT) / 8;
            if (nDTSize <= 0)
                nDTSize = 1;

            if (nBlockXSize > 0 && nBlockYSize > 0 &&
                nBlockXSize < 1000000 && nBlockYSize < 1000000)
            {
                size_t nBytes =
                    static_cast<size_t>(nBlockXSize) *
                    static_cast<size_t>(nBlockYSize) *
                    static_cast<size_t>(nDTSize);
                if (nBytes > 0 && nBytes < (64u * 1024u * 1024u))
                {
                    void* pBlock = VSIMalloc3(nBlockXSize, nBlockYSize, nDTSize);
                    if (pBlock != nullptr)
                    {
                        GDALRasterIO(hBand, GF_Read,
                                     0, 0, nBlockXSize, nBlockYSize,
                                     pBlock, nBlockXSize, nBlockYSize,
                                     eDT, 0, 0);
                        VSIFree(pBlock);
                    }
                }
            }

            // --- Anchor: full-raster RasterIO drives the g2clib unpack
            //     path (ReadGribData -> ReadGrib2Record -> g2_getfld ->
            //     g2_unpack7 -> simunpack -> gbits). ---
            if (nXSize > 0 && nYSize > 0 &&
                nXSize < 1000000 && nYSize < 1000000)
            {
                size_t nFullBytes =
                    static_cast<size_t>(nXSize) *
                    static_cast<size_t>(nYSize) *
                    static_cast<size_t>(nDTSize);
                if (nFullBytes > 0 && nFullBytes < (64u * 1024u * 1024u))
                {
                    void* pFull = VSIMalloc3(nXSize, nYSize, nDTSize);
                    if (pFull != nullptr)
                    {
                        GDALRasterIO(hBand, GF_Read,
                                     0, 0, nXSize, nYSize,
                                     pFull, nXSize, nYSize,
                                     eDT, 0, 0);
                        VSIFree(pFull);
                    }
                }
            }
        }

        GDALClose(hDS);
    }

    CPLPopErrorHandler();
    VSIUnlink(MEM_FILENAME);
    return 0;
}