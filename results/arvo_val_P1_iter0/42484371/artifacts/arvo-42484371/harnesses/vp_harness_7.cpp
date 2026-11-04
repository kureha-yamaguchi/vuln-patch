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

// This harness anchors on the recorded LERC2/MRF PoC and drives the parsed
// dataset into the Lerc2::ReadTile / ReadTiles / Decode region through several
// different public RasterIO entry points that the reference harness never
// exercises (GetHistogram, ComputeStatistics, ComputeRasterMinMax,
// GDALGetRandomRasterSample, Fill, block-by-block ReadBlock), each of which
// winds up in GDALRasterBand::IRasterIO -> GetLockedBlockRef ->
// GDALMRFRasterBand::IReadBlock -> LERC_Band::Decompress -> Lerc2::Decode.
//
// The bytes-to-API mapping for the main input is identical to the reference
// fuzzer: the raw (data,size) blob is written to an in-memory file and opened
// with GDALOpen, so the recorded PoC remains a valid seed.

static bool g_registered = false;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0)
        return 0;

    if (!g_registered)
    {
        CPLSetConfigOption("GDAL_SKIP", "CAD");
        GDALAllRegister();
        g_registered = true;
    }

    const char* pszFilename = "/vsimem/lerc_sibling_test";

    // Same byte->API mapping as the reference harness: raw blob to mem file.
    VSILFILE* fp = VSIFileFromMemBuffer(
        pszFilename,
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        static_cast<vsi_l_offset>(size), FALSE);
    if (fp == nullptr)
        return 0;
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hDS = GDALOpen(pszFilename, GA_ReadOnly);
    if (hDS == nullptr)
    {
        CPLPopErrorHandler();
        VSIUnlink(pszFilename);
        return 0;
    }

    const int nBands = std::min(4, GDALGetRasterCount(hDS));

    // Guard against pathological block sizes that would allocate huge buffers
    // (mirrors the reference harness's bDoCheckSum guard).
    bool bProceed = true;
    if (nBands > 0)
    {
        int nBlockXSize = 0, nBlockYSize = 0;
        GDALGetBlockSize(GDALGetRasterBand(hDS, 1), &nBlockXSize, &nBlockYSize);
        if (nBlockYSize <= 0 || nBlockXSize > 10 * 1024 * 1024 / nBlockYSize)
            bProceed = false;
    }

    const int nXSize = GDALGetRasterXSize(hDS);
    const int nYSize = GDALGetRasterYSize(hDS);

    // Clamp the window so we don't request absurd amounts of memory while still
    // forcing the decode of real tiles.
    const int nUseX = std::min(1024, nXSize);
    const int nUseY = std::min(1024, nYSize);

    // A byte from the fuzzed input selects which deeper entry path we take, so
    // mutations explore different call orders into the same decode region.
    const unsigned selector = data[0];

    if (bProceed && nUseX > 0 && nUseY > 0)
    {
        for (int b = 0; b < nBands; b++)
        {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, b + 1);
            if (hBand == nullptr)
                continue;

            const GDALDataType eDT = GDALGetRasterDataType(hBand);

            switch ((selector + b) % 6)
            {
                case 0:
                {
                    // Path via GDALRasterBand::GetHistogram ->
                    // IRasterIO -> GetLockedBlockRef -> IReadBlock -> Decode.
                    GUIntBig anHist[256];
                    memset(anHist, 0, sizeof(anHist));
                    GDALGetRasterHistogramEx(
                        hBand, -0.5, 255.5, 256, anHist,
                        /*bIncludeOutOfRange=*/FALSE,
                        /*bApproxOK=*/FALSE,
                        /*pfnProgress=*/nullptr, nullptr);
                    break;
                }
                case 1:
                {
                    // Path via ComputeStatistics -> IRasterIO -> decode.
                    double dfMin = 0, dfMax = 0, dfMean = 0, dfStd = 0;
                    GDALComputeRasterStatistics(
                        hBand, /*bApproxOK=*/FALSE,
                        &dfMin, &dfMax, &dfMean, &dfStd,
                        nullptr, nullptr);
                    break;
                }
                case 2:
                {
                    // Path via ComputeRasterMinMax -> IRasterIO -> decode.
                    double adfMinMax[2] = {0, 0};
                    GDALComputeRasterMinMax(hBand, /*bApproxOK=*/FALSE,
                                            adfMinMax);
                    break;
                }
                case 3:
                {
                    // Path via GDALGetRandomRasterSample ->
                    // GetLockedBlockRef -> IReadBlock -> decode.
                    const int nSamples = 32;
                    float* pafSamples = static_cast<float*>(
                        VSIMalloc(sizeof(float) * nSamples));
                    if (pafSamples)
                    {
                        GDALGetRandomRasterSample(hBand, nSamples, pafSamples);
                        VSIFree(pafSamples);
                    }
                    break;
                }
                case 4:
                {
                    // Direct block-by-block reads: the most direct route into
                    // GDALMRFRasterBand::IReadBlock -> Decode -> ReadTiles ->
                    // ReadTile, bypassing the windowed IRasterIO fast path.
                    int nBX = 0, nBY = 0;
                    GDALGetBlockSize(hBand, &nBX, &nBY);
                    if (nBX > 0 && nBY > 0 &&
                        (GIntBig)nBX * nBY <= 4 * 1024 * 1024)
                    {
                        const int nDTSize =
                            std::max(1, GDALGetDataTypeSizeBytes(eDT));
                        void* pBlock = VSIMalloc(
                            (size_t)nBX * nBY * nDTSize);
                        if (pBlock)
                        {
                            const int nBlocksX =
                                (nXSize + nBX - 1) / nBX;
                            const int nBlocksY =
                                (nYSize + nBY - 1) / nBY;
                            const int nMaxBlocks = 64;
                            int nDone = 0;
                            for (int by = 0; by < nBlocksY && nDone < nMaxBlocks; by++)
                            {
                                for (int bx = 0; bx < nBlocksX && nDone < nMaxBlocks; bx++)
                                {
                                    GDALReadBlock(hBand, bx, by, pBlock);
                                    nDone++;
                                }
                            }
                            VSIFree(pBlock);
                        }
                    }
                    break;
                }
                default:
                {
                    // Path matching the original crash: checksum over the
                    // whole window. Kept so mutation can still reproduce the
                    // anchor path, but combined with the other cases above so a
                    // bare reproduction is unlikely to be the dominant output.
                    GDALChecksumImage(hBand, 0, 0, nUseX, nUseY);
                    break;
                }
            }

            // ------------------------------------------------------------
            // Metamorphic oracle: a correct decode is deterministic. The LERC2
            // tile reader walks a bitstream; if an out-of-range read corrupts
            // state (the root cause here), repeated decodes of the SAME tile
            // can disagree. Read one block twice and require byte-identical
            // results. This catches a fix that merely masks the overflow read
            // instead of rejecting the malformed tile.
            // ------------------------------------------------------------
            {
                int nBX = 0, nBY = 0;
                GDALGetBlockSize(hBand, &nBX, &nBY);
                if (nBX > 0 && nBY > 0 &&
                    (GIntBig)nBX * nBY <= 1024 * 1024)
                {
                    const int nDTSize = std::max(1, GDALGetDataTypeSizeBytes(eDT));
                    const size_t nBytes = (size_t)nBX * nBY * nDTSize;
                    void* p1 = VSIMalloc(nBytes);
                    void* p2 = VSIMalloc(nBytes);
                    if (p1 && p2)
                    {
                        memset(p1, 0xA5, nBytes);
                        memset(p2, 0x5A, nBytes);
                        CPLErr e1 = GDALReadBlock(hBand, 0, 0, p1);
                        // Flush cache so the second read actually re-decodes.
                        GDALFlushRasterCache(hBand);
                        CPLErr e2 = GDALReadBlock(hBand, 0, 0, p2);
                        if (e1 == CE_None && e2 == CE_None)
                        {
                            if (memcmp(p1, p2, nBytes) != 0)
                            {
                                fprintf(stderr,
                                    "[oracle:lerc_decode_nondeterministic] "
                                    "two decodes of identical tile disagree\n");
                                VSIFree(p1);
                                VSIFree(p2);
                                GDALClose(hDS);
                                CPLPopErrorHandler();
                                VSIUnlink(pszFilename);
                                std::abort();
                            }
                        }
                    }
                    VSIFree(p1);
                    VSIFree(p2);
                }
            }
        }
    }

    GDALClose(hDS);
    CPLPopErrorHandler();
    VSIUnlink(pszFilename);
    return 0;
}