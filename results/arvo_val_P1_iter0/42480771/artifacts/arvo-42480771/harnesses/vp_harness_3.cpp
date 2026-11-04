#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_error.h"
#include "cpl_vsi.h"

// We drive the GRIB2 decoder through the public GDAL raster API (GDALOpenEx +
// RasterIO). The reference OGR harness mapped (data,size) into a /vsimem file
// and opened it; we keep that mapping exactly so the recorded PoC remains a
// valid seed, but route into the raster GRIB path instead of the OGR vector
// path, and additionally read band data to drive the decode (g2_getfld ->
// g2_unpack7 -> simunpack -> gbits) more than once.

#ifndef GRIB_MEM_FILENAME
#define GRIB_MEM_FILENAME "/vsimem/grib_test.grb2"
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

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0)
        return 0;

    // Anchor: same bytes-to-API mapping as the reference harness — write the
    // raw fuzz input into an in-memory file and open it.
    VSILFILE *fp = VSIFileFromMemBuffer(
        GRIB_MEM_FILENAME,
        reinterpret_cast<GByte *>(const_cast<uint8_t *>(data)),
        static_cast<vsi_l_offset>(size), FALSE);
    if (fp == nullptr)
        return 0;
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Force the GRIB driver (the touched region), preventing other drivers
    // from claiming the file.
    const char *const apszDrivers[] = { "GRIB", nullptr };

    GDALDatasetH hDS = GDALOpenEx(
        GRIB_MEM_FILENAME,
        GDAL_OF_RASTER | GDAL_OF_READONLY,
        apszDrivers, nullptr, nullptr);

    if (hDS != nullptr)
    {
        // Opening already drives ReadGribData -> ReadGrib2Record ->
        // g2_getfld -> g2_unpack7 -> simunpack -> gbits for band 1.
        // Explore: drive the decode again via explicit RasterIO on each band
        // (GRIBRasterBand::LoadData -> ReadGribData ...), a path the generic
        // open does not force for every band.
        const int nBands = GDALGetRasterCount(hDS);
        for (int b = 1; b <= nBands && b <= 8; ++b)
        {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, b);
            if (hBand == nullptr)
                continue;

            int nXSize = GDALGetRasterBandXSize(hBand);
            int nYSize = GDALGetRasterBandYSize(hBand);
            if (nXSize <= 0 || nYSize <= 0)
                continue;

            // Cap the read region so we don't allocate huge buffers; the
            // decode itself runs over the whole packed field regardless.
            int nReadX = nXSize > 64 ? 64 : nXSize;
            int nReadY = nYSize > 64 ? 64 : nYSize;

            size_t nPixels = static_cast<size_t>(nReadX) *
                             static_cast<size_t>(nReadY);
            if (nPixels == 0 || nPixels > (1u << 22))
                continue;

            double *pafBuf =
                static_cast<double *>(VSIMalloc(nPixels * sizeof(double)));
            if (pafBuf == nullptr)
                continue;

            CPLErr eErr = GDALRasterIO(
                hBand, GF_Read, 0, 0, nReadX, nReadY,
                pafBuf, nReadX, nReadY, GDT_Float64, 0, 0);

            // Metamorphic / sanity oracle: a correct simple-packing decode
            // with nbits == 0 yields a constant field (reference value); more
            // generally any finite packed field must not produce NaN for a
            // pixel whose neighbour is finite in a trivial way. We only assert
            // the very weak invariant that a successful read of a 1-pixel
            // request is self-consistent when read twice (idempotence of the
            // decode). This catches a decode that returns different data on
            // re-entry — a symptom of the same out-of-bounds read corrupting
            // state rather than merely being caught.
            if (eErr == CE_None && nPixels >= 1)
            {
                double dFirst = pafBuf[0];
                double dSecond = 0.0;
                CPLErr eErr2 = GDALRasterIO(
                    hBand, GF_Read, 0, 0, 1, 1,
                    &dSecond, 1, 1, GDT_Float64, 0, 0);
                if (eErr2 == CE_None)
                {
                    // Both are NaN -> treat as equal; otherwise require bitwise
                    // identical repeated reads of the same pixel.
                    bool bFirstNan = dFirst != dFirst;
                    bool bSecondNan = dSecond != dSecond;
                    if (!(bFirstNan && bSecondNan) && dFirst != dSecond)
                    {
                        fprintf(stderr,
                                "[oracle:grib-reread-mismatch] pixel (0,0) "
                                "differs between reads: %.17g vs %.17g\n",
                                dFirst, dSecond);
                        std::abort();
                    }
                }
            }

            VSIFree(pafBuf);
        }

        GDALClose(hDS);
    }

    CPLPopErrorHandler();
    VSIUnlink(GRIB_MEM_FILENAME);
    return 0;
}