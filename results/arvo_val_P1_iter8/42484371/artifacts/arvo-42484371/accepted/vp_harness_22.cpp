#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <algorithm>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_vsi.h"
#include "gdal_alg.h"
#include "gdal_frmts.h"

#define MEM_FILENAME "/vsimem/lerc2_h2_test"

// Build a LERC2 container that drives dt=Byte, maxZError != 0.5 (so the
// Huffman path is skipped and the bit-stuffer branch in ReadTile is used).
// The fuzzer owns the tile comprFlag byte and the stuffer payload.

static void InitOnce()
{
    static bool done = false;
    if (!done)
    {
        GDALAllRegister();
        CPLSetConfigOption("GDAL_SKIP", "CAD");
        done = true;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    InitOnce();

    // Keep the reference harness's bytes->API mapping: the whole (data,size)
    // blob is the file opened by GDALOpen via /vsimem. The PoC is already a
    // valid MRF/LERC container, so we pass it straight through and let the
    // fuzzer mutate the LERC2 header fields (dt, maxZError) and per-tile
    // comprFlag / stuffer bytes.
    VSILFILE *fp = VSIFileFromMemBuffer(
        MEM_FILENAME,
        reinterpret_cast<GByte *>(const_cast<uint8_t *>(data)),
        static_cast<vsi_l_offset>(size), FALSE);
    if (fp == nullptr)
        return 0;
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hDS = nullptr;
    try
    {
        hDS = GDALOpen(MEM_FILENAME, GA_ReadOnly);
    }
    catch (...)
    {
        CPLPopErrorHandler();
        VSIUnlink(MEM_FILENAME);
        return 0;
    }

    if (hDS == nullptr)
    {
        CPLPopErrorHandler();
        VSIUnlink(MEM_FILENAME);
        return 0;
    }

    const int nBands = std::min(10, GDALGetRasterCount(hDS));

    try
    {
        for (int i = 0; i < nBands; i++)
        {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, i + 1);
            if (hBand == nullptr)
                continue;

            int nBlockXSize = 0, nBlockYSize = 0;
            GDALGetBlockSize(hBand, &nBlockXSize, &nBlockYSize);
            if (nBlockYSize <= 0 || nBlockXSize <= 0)
                continue;
            if (nBlockXSize > 10 * 1024 * 1024 / nBlockYSize)
                continue;

            const int nXSize = std::min(1024, GDALGetRasterXSize(hDS));
            const int nYSize = std::min(1024, GDALGetRasterYSize(hDS));
            if (nXSize < 1 || nYSize < 1)
                continue;

            // NEW ROUTE into GetLockedBlockRef -> IReadBlock -> LERC_Band::
            // Decompress -> Lerc2::Decode -> ReadTiles -> ReadTile, via
            // GDALRasterBand::GetHistogram (a caller of GetLockedBlockRef that
            // no accepted harness uses), driving the same decoded block.
            GUIntBig anHist[256];
            memset(anHist, 0, sizeof(anHist));
            GDALGetRasterHistogramEx(hBand, -0.5, 255.5, 256, anHist,
                                     /*bIncludeOutOfRange=*/FALSE,
                                     /*bApproxOK=*/FALSE,
                                     nullptr, nullptr);

            // A second, distinct caller of GetLockedBlockRef that no accepted
            // harness drives: ComputeRasterMinMax -> GetLockedBlockRef ->
            // IReadBlock -> ... -> ReadTile. Exercises the bit-stuffed tile
            // decode once more along a different outer path.
            double adfMinMax[2] = {0.0, 0.0};
            GDALComputeRasterMinMax(hBand, /*bApproxOK=*/FALSE, adfMinMax);
        }
    }
    catch (...)
    {
        GDALClose(hDS);
        CPLPopErrorHandler();
        VSIUnlink(MEM_FILENAME);
        return 0;
    }

    GDALClose(hDS);
    CPLPopErrorHandler();
    VSIUnlink(MEM_FILENAME);
    return 0;
}