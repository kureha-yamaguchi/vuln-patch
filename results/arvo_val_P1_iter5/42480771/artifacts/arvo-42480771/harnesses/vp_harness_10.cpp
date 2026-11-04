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
#define MEM_FILENAME "/vsimem/test.grib2"
#endif

static void EnsureInit()
{
    static bool inited = false;
    if (!inited)
    {
        GDALAllRegister();
        inited = true;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    // Keep the reference harness's byte-to-API mapping EXACTLY:
    // write the raw fuzz bytes verbatim into an in-memory file and open it.
    // The GRIB driver (GRIBDataset::Open) parses this blob, and for the PoC
    // it drives ReadGrib2Record -> g2_getfld -> g2_unpack7 -> simunpack/gbits.
    //
    // Exploration for sibling bugs (H2: pngunpack via DRS template 40/41,
    // and the other DRS branches) is achieved purely through the fuzzer's
    // mutations of these bytes: by not clamping or re-encoding anything, any
    // mutated input whose Section 5 selects idrsnum 40/41/2/3/50 will route
    // through pngunpack/comunpack/spectral, which share the same unchecked
    // ndpts/nbits -> gbits over-read assumption.

    VSILFILE *fp = VSIFileFromMemBuffer(
        MEM_FILENAME,
        reinterpret_cast<GByte *>(const_cast<uint8_t *>(data)),
        static_cast<vsi_l_offset>(size),
        FALSE);
    if (fp == nullptr)
        return 0;
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Primary route (anchors the PoC): open as a dataset.
    GDALDatasetH hDS = GDALOpenEx(
        MEM_FILENAME,
        GDAL_OF_READONLY | GDAL_OF_RASTER,
        nullptr, nullptr, nullptr);

    if (hDS != nullptr)
    {
        // Exploration: force the other caller of GRIBRasterBand::ReadGribData
        // (via LoadData reached through band RasterIO) so later-band / subgrid
        // unpack paths are exercised with whatever ndpts/nbits the mutated
        // template declared.
        int nBands = GDALGetRasterCount(hDS);
        int nXSize = GDALGetRasterXSize(hDS);
        int nYSize = GDALGetRasterYSize(hDS);

        // Bound the amount of work so the harness stays fast.
        if (nXSize > 0 && nYSize > 0 &&
            static_cast<int64_t>(nXSize) * nYSize <= (1 << 22))
        {
            for (int b = 1; b <= nBands && b <= 4; ++b)
            {
                GDALRasterBandH hBand = GDALGetRasterBand(hDS, b);
                if (hBand == nullptr)
                    continue;
                int nBX = 0, nBY = 0;
                GDALGetBlockSize(hBand, &nBX, &nBY);
                if (nBX <= 0 || nBY <= 0)
                    continue;
                if (static_cast<int64_t>(nBX) * nBY > (1 << 20))
                    continue;
                // Read the first block; this drives LoadData ->
                // ReadGribData -> ReadGrib2Record -> g2_getfld -> unpack7.
                void *pBlock = VSIMalloc(static_cast<size_t>(nBX) *
                                         static_cast<size_t>(nBY) *
                                         sizeof(double));
                if (pBlock != nullptr)
                {
                    GDALRasterIO(hBand, GF_Read,
                                 0, 0,
                                 (nBX < nXSize ? nBX : nXSize),
                                 (nBY < nYSize ? nBY : nYSize),
                                 pBlock,
                                 (nBX < nXSize ? nBX : nXSize),
                                 (nBY < nYSize ? nBY : nYSize),
                                 GDT_Float64, 0, 0);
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