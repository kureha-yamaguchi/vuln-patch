#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_error.h"
#include "cpl_vsi.h"

#define MEM_FILENAME "/vsimem/test.grib2"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static bool bInit = false;
    if (!bInit)
    {
        GDALAllRegister();
        bInit = true;
    }

    // Feed the raw PoC bytes directly to the API the same way the reference
    // harness does: write (data,size) verbatim into an in-memory file, then
    // let the GRIB driver parse and unpack it. This drives
    // GDALOpen -> GRIBDataset::Open -> ReadGribData -> ReadGrib2Record ->
    // g2_getfld -> g2_unpack7 -> {simunpack,pngunpack,comunpack} -> gbits.
    //
    // The PoC selects DRS template 5.0 (simple packing). libFuzzer mutations
    // of the Section 5 DRS template number field (and Section 7 payload) will
    // steer this into the idrsnum==40/41 (PNG) branch -> pngunpack -> gbits,
    // which is the sibling site this harness targets. We do NOT re-encode or
    // clamp anything; the fuzzer owns all the controlling fields.
    VSILFILE* fp = VSIFileFromMemBuffer(
        MEM_FILENAME,
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        static_cast<vsi_l_offset>(size),
        FALSE);
    if (fp == nullptr)
        return 0;
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hDS = GDALOpenEx(
        MEM_FILENAME,
        GDAL_OF_RASTER | GDAL_OF_READONLY,
        nullptr, nullptr, nullptr);

    if (hDS != nullptr)
    {
        // Exploration: force band data reads, which route through
        // GRIBRasterBand::LoadData -> ReadGribData -> ReadGrib2Record ->
        // g2_getfld -> g2_unpack7 -> pngunpack/simunpack -> gbits for every
        // band / subgrid, a distinct caller chain than Open's probe read.
        int nBands = GDALGetRasterCount(hDS);
        for (int b = 1; b <= nBands && b <= 8; ++b)
        {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, b);
            if (hBand == nullptr)
                continue;

            int nXSize = GDALGetRasterBandXSize(hBand);
            int nYSize = GDALGetRasterBandYSize(hBand);
            if (nXSize <= 0 || nYSize <= 0)
                continue;

            // Clamp the read window to a small region; we don't need the whole
            // grid, just enough to drive LoadData's unpack path.
            int nReadX = nXSize > 64 ? 64 : nXSize;
            int nReadY = nYSize > 64 ? 64 : nYSize;

            double* pafScan = static_cast<double*>(
                VSIMalloc3(sizeof(double), nReadX, nReadY));
            if (pafScan == nullptr)
                continue;

            GDALRasterIO(hBand, GF_Read, 0, 0, nReadX, nReadY,
                         pafScan, nReadX, nReadY, GDT_Float64, 0, 0);
            VSIFree(pafScan);
        }

        GDALClose(hDS);
    }

    CPLPopErrorHandler();

    VSIUnlink(MEM_FILENAME);

    return 0;
}