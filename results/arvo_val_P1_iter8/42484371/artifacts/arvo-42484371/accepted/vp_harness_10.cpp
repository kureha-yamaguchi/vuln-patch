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

#define MEM_FILENAME "/vsimem/test_h6"

static void ensure_init()
{
    static bool done = false;
    if (!done)
    {
        CPLSetConfigOption("GDAL_SKIP", "CAD");
        GDALAllRegister();
        done = true;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    ensure_init();

    // Keep the reference harness's byte-to-API mapping exactly:
    // write (data, size) verbatim to the in-memory file, open as a GDAL
    // dataset, and (anchor) run GDALChecksumImage on each band, which drives
    // GDALRasterIO -> IReadBlock -> LERC_Band::Decompress. When the blob magic
    // is not the Lerc2 file key, Decompress falls through to DecompressLERC ->
    // CntZImage::read/readTiles (the H6 LERC v1 path), exercising the sibling
    // tiled decoder that makes the same unbounded-advance assumption.

    VSILFILE* fp = VSIFileFromMemBuffer(
        MEM_FILENAME,
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        static_cast<vsi_l_offset>(size), FALSE);
    if (fp == nullptr)
        return 0;
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hDS = GDALOpen(MEM_FILENAME, GA_ReadOnly);
    if (hDS == nullptr)
    {
        CPLPopErrorHandler();
        VSIUnlink(MEM_FILENAME);
        return 0;
    }

    const int nBands = std::min(10, GDALGetRasterCount(hDS));

    bool bDoCheckSum = true;
    if (nBands > 0)
    {
        int nBlockXSize = 0, nBlockYSize = 0;
        GDALGetBlockSize(GDALGetRasterBand(hDS, 1), &nBlockXSize, &nBlockYSize);
        if (nBlockYSize == 0 || nBlockXSize > 10 * 1024 * 1024 / nBlockYSize)
            bDoCheckSum = false;
    }

    const int nXSize = std::min(1024, GDALGetRasterXSize(hDS));
    const int nYSize = std::min(1024, GDALGetRasterYSize(hDS));

    for (int i = 0; i < nBands; i++)
    {
        GDALRasterBandH hBand = GDALGetRasterBand(hDS, i + 1);
        if (hBand == nullptr)
            continue;

        // --- NEW ROUTES into the same block-fetch / decode region, driven
        // --- through public entry points the reference harness does not call,
        // --- BEFORE the anchored checksum call. These all funnel through
        // --- GetLockedBlockRef -> IReadBlock -> Decompress -> DecompressLERC
        // --- (CntZImage::readTiles for the LERC v1 container, H6).

        // Route A: histogram computation (GDALRasterBand::GetHistogram).
        {
            GUIntBig anHistogram[256];
            memset(anHistogram, 0, sizeof(anHistogram));
            GDALGetRasterHistogramEx(hBand, 0.0, 255.0, 256, anHistogram,
                                     FALSE, TRUE, GDALDummyProgress, nullptr);
        }

        // Route B: band statistics (GDALRasterBand::ComputeStatistics).
        {
            double dfMin = 0, dfMax = 0, dfMean = 0, dfStdDev = 0;
            GDALComputeRasterStatistics(hBand, TRUE, &dfMin, &dfMax, &dfMean,
                                        &dfStdDev, GDALDummyProgress, nullptr);
        }

        // Route C: min/max computation (GDALRasterBand::ComputeRasterMinMax).
        {
            double adfMinMax[2] = {0, 0};
            GDALComputeRasterMinMax(hBand, TRUE, adfMinMax);
        }

        // Route D: random sampling (GDALGetRandomRasterSample ->
        // GetLockedBlockRef), another distinct outer caller.
        if (nXSize > 0 && nYSize > 0)
        {
            const int nSamples = 16;
            float* pafSamples = static_cast<float*>(
                VSIMalloc(static_cast<size_t>(nSamples) * sizeof(float)));
            if (pafSamples)
            {
                GDALGetRandomRasterSample(hBand, nSamples, pafSamples);
                VSIFree(pafSamples);
            }
        }

        // --- ANCHOR: the reference harness's own call, unchanged. On the
        // --- vulnerable build the PoC crashes here (or in one of the routes
        // --- above, which decode the same blob through the same region).
        if (bDoCheckSum && nXSize > 0 && nYSize > 0)
        {
            GDALChecksumImage(hBand, 0, 0, nXSize, nYSize);
        }
    }

    GDALClose(hDS);
    CPLPopErrorHandler();
    VSIUnlink(MEM_FILENAME);
    return 0;
}