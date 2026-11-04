#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_error.h"
#include "cpl_vsi.h"
#include "cpl_string.h"

#ifndef MEM_FILENAME
#define MEM_FILENAME "/vsimem/test.grb2"
#endif

extern "C" int LLVMFuzzerInitialize(int *argc, char ***argv);
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerInitialize(int * /*argc*/, char ***argv)
{
    const char *exe_path = (*argv)[0];
    CPLSetConfigOption("GDAL_DATA", CPLGetPath(exe_path));
    GDALAllRegister();
    return 0;
}

// Force the GRIB decoder down the Section 7 unpack path (g2_getfld ->
// g2_unpack7 -> simunpack -> gbits) where the heap-buffer-overflow READ
// happens.  We feed the raw fuzzed bytes to the GRIB driver exactly as the
// reference harness feeds bytes to OGR: through a /vsimem file, no re-encode.
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0)
        return 0;

    static bool bInit = false;
    if (!bInit)
    {
        GDALAllRegister();
        bInit = true;
    }

    // Write the raw bytes into a memory file (anchor: identical bytes-to-API
    // mapping as the reference harness -- the PoC stays a valid seed).
    VSILFILE *fp = VSIFileFromMemBuffer(
        MEM_FILENAME,
        reinterpret_cast<GByte *>(const_cast<uint8_t *>(data)),
        static_cast<vsi_l_offset>(size), FALSE);
    if (fp == nullptr)
        return 0;
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Open through the public GDAL API.  For GRIB, GRIBDataset::Open reads the
    // first band's data during Open (ReadGribData -> ReadGrib2Record ->
    // unpk_grib2 -> unpk_g2ncep -> g2_getfld -> g2_unpack7 -> simunpack ->
    // gbits), which is the crash call chain.
    const char *const apszAllowed[] = { "GRIB", nullptr };
    GDALDatasetH hDS = GDALOpenEx(MEM_FILENAME, GDAL_OF_RASTER,
                                  apszAllowed, nullptr, nullptr);

    if (hDS != nullptr)
    {
        // EXPLORE: drive the parsed dataset deeper through additional call
        // paths into the same unpack region (LoadData / ReadGribData reached
        // via raster block reads) that Open may not have exercised for every
        // band / subgrid.
        const int nBands = GDALGetRasterCount(hDS);
        for (int iBand = 1; iBand <= nBands; ++iBand)
        {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, iBand);
            if (hBand == nullptr)
                continue;

            int nXSize = GDALGetRasterBandXSize(hBand);
            int nYSize = GDALGetRasterBandYSize(hBand);
            if (nXSize <= 0 || nYSize <= 0)
                continue;

            // Clamp to avoid huge allocations while still forcing a real
            // decode of at least part of the field.
            int nReadX = nXSize > 256 ? 256 : nXSize;
            int nReadY = nYSize > 256 ? 256 : nYSize;

            int nBlockX = 0, nBlockY = 0;
            GDALGetBlockSize(hBand, &nBlockX, &nBlockY);

            // Reading forces LoadData() -> ReadGribData() -> ReadGrib2Record()
            // -> the g2_unpack7/simunpack/gbits chain for this band.
            size_t nPixels = static_cast<size_t>(nReadX) * nReadY;
            double *pafScan =
                static_cast<double *>(VSI_MALLOC2_VERBOSE(sizeof(double) * nReadX, nReadY));
            if (pafScan != nullptr)
            {
                GDALRasterIO(hBand, GF_Read, 0, 0, nReadX, nReadY,
                             pafScan, nReadX, nReadY, GDT_Float64, 0, 0);
                VSIFree(pafScan);
            }
            (void)nPixels;

            // Re-entrant read of a single block to exercise the cached-block
            // decode path as well.
            if (nBlockX > 0 && nBlockY > 0 &&
                static_cast<size_t>(nBlockX) * nBlockY < (1u << 24))
            {
                void *pBlock =
                    VSI_MALLOC2_VERBOSE(GDALGetDataTypeSizeBytes(
                                            GDALGetRasterDataType(hBand)) *
                                            nBlockX,
                                        nBlockY);
                if (pBlock != nullptr)
                {
                    GDALReadBlock(hBand, 0, 0, pBlock);
                    VSIFree(pBlock);
                }
            }
        }

        GDALClose(hDS);
    }

    CPLPopErrorHandler();
    VSIUnlink(MEM_FILENAME);
    return 0;
}