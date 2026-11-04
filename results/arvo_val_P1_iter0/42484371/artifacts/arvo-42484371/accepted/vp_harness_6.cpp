/******************************************************************************
 * Sibling-bug harness for the LERC2 ReadTile heap-buffer-overflow.
 *
 * Root cause: Lerc2::ReadTile / ReadTiles / Decode trust header-derived tile
 * geometry and bit-stuffed counts without bounding them against the actual
 * compressed blob size, so the decoder walks past the end of the heap buffer
 * that GDALMRFRasterBand::IReadBlock allocated (sized tinfo.size + 3).
 *
 * The reference harness drives GDALChecksumImage, which enters via
 * GDALRasterIO -> IRasterIO -> GetLockedBlockRef -> IReadBlock -> Decompress
 * -> Lerc2::Decode -> ReadTiles -> ReadTile.  We keep the exact same
 * bytes-to-API mapping (write the raw fuzz bytes into /vsimem, GDALOpen it)
 * so the recorded PoC stays valid, then diverge by driving the SAME decoded
 * state through DIFFERENT public RasterIO entry points and RasterBand
 * aggregate methods (ComputeRasterMinMax, GetHistogram, GDALGetRandomRasterSample,
 * tiled sub-window RasterIO) that each independently funnel into
 * GetLockedBlockRef -> IReadBlock -> Decompress -> ReadTile, covering the
 * uncovered sibling call paths listed in the route-in graph.
 *
 * It additionally adds a metamorphic oracle no sanitizer performs: two
 * independent reads of the identical pixel window of the identical band must
 * produce byte-identical output (deterministic decode).  A LERC2 decoder that
 * reads uninitialised / out-of-bounds memory can yield differing results for
 * the same request, which this catches even when ASan happens not to fire.
 ******************************************************************************/

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <algorithm>
#include <vector>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_vsi.h"
#include "gdal_alg.h"
#include "gdal_frmts.h"

#define MEM_FILENAME "/vsimem/lerc_sibling_test"

extern "C" int LLVMFuzzerInitialize(int* /*argc*/, char*** argv)
{
    const char* exe_path = (*argv)[0];
    CPLSetConfigOption("GDAL_DATA", CPLGetPath(exe_path));
    // Restrict registered drivers so mutated inputs preferentially land on MRF
    // (the LERC-bearing driver), while keeping common deps registered.
    CPLSetConfigOption("GDAL_SKIP", "CAD");
    GDALAllRegister();
    return 0;
}

static void ExerciseBand(GDALRasterBandH hBand, int nXSize, int nYSize,
                         GDALDataType eDT)
{
    if (hBand == nullptr || nXSize < 1 || nYSize < 1)
        return;

    const int nW = std::min(256, nXSize);
    const int nH = std::min(256, nYSize);

    // --- Path 1: full-window packed RasterIO (same shape as checksum reads) ---
    // This is the primary route into IReadBlock -> Decompress -> ReadTile.
    const int nDTSize = GDALGetDataTypeSizeBytes(eDT);
    if (nDTSize > 0)
    {
        const size_t nPix = static_cast<size_t>(nW) * nH;
        // Guard against absurd allocations from a mutated header.
        if (nPix <= (16u * 1024u * 1024u) / static_cast<size_t>(nDTSize))
        {
            std::vector<unsigned char> bufA(nPix * nDTSize);
            std::vector<unsigned char> bufB(nPix * nDTSize);

            CPLErr eA = GDALRasterIO(hBand, GF_Read, 0, 0, nW, nH,
                                     bufA.data(), nW, nH, eDT, 0, 0);
            // Metamorphic oracle: identical request must give identical bytes.
            CPLErr eB = GDALRasterIO(hBand, GF_Read, 0, 0, nW, nH,
                                     bufB.data(), nW, nH, eDT, 0, 0);
            if (eA == CE_None && eB == CE_None)
            {
                if (memcmp(bufA.data(), bufB.data(), bufA.size()) != 0)
                {
                    fprintf(stderr,
                            "[oracle:lerc-nondeterministic-decode] two identical "
                            "RasterIO reads of the same window disagreed\n");
                    std::abort();
                }
            }
        }
    }

    // --- Path 2: sub-window / strided RasterIO (different block offsets) ---
    // Walks into GetLockedBlockRef for interior blocks, a path the plain
    // full-image checksum read may not fully exercise.
    if (nW >= 3 && nH >= 3)
    {
        const int sx = nW / 2;
        const int sy = nH / 2;
        const int ox = nW / 3;
        const int oy = nH / 3;
        std::vector<unsigned char> sub(static_cast<size_t>(sx) * sy * 8);
        GDALRasterIO(hBand, GF_Read, ox, oy, sx, sy,
                     sub.data(), sx, sy, GDT_Float64, 0, 0);
    }

    // --- Path 3: aggregate statistics -> GetLockedBlockRef sibling callers ---
    // ComputeRasterMinMax and GetHistogram each independently drive
    // GetLockedBlockRef -> IReadBlock -> Decompress -> ReadTile.
    {
        double adfMinMax[2] = {0.0, 0.0};
        GDALComputeRasterMinMax(hBand, TRUE, adfMinMax);
    }
    {
        double adfMinMax[2] = {0.0, 0.0};
        GDALComputeRasterMinMax(hBand, FALSE, adfMinMax);
    }
    {
        GUIntBig anHist[32];
        memset(anHist, 0, sizeof(anHist));
        GDALGetRasterHistogramEx(hBand, 0.0, 255.0, 32, anHist,
                                 FALSE, TRUE, nullptr, nullptr);
    }

    // --- Path 4: random raster sample -> GDALGetRandomRasterSample ---
    {
        const int nSamples = 32;
        std::vector<float> samples(nSamples);
        GDALGetRandomRasterSample(hBand, nSamples, samples.data());
    }

    // --- Path 5: the original crash entry point, GDALChecksumImage ---
    GDALChecksumImage(hBand, 0, 0, nW, nH);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0 || size > (10u * 1024u * 1024u))
        return 0;

    // Same bytes-to-API mapping as the reference harness: hand the raw fuzz
    // bytes to GDAL through an in-memory file, no re-encoding, no length prefix.
    VSILFILE* fp = VSIFileFromMemBuffer(
        MEM_FILENAME,
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        static_cast<vsi_l_offset>(size), FALSE);
    if (fp == nullptr)
        return 0;
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hDS = GDALOpen(MEM_FILENAME, GA_ReadOnly);
    if (hDS != nullptr)
    {
        const int nBands = std::min(10, GDALGetRasterCount(hDS));
        const int nXSize = GDALGetRasterXSize(hDS);
        const int nYSize = GDALGetRasterYSize(hDS);

        // Mirror the reference harness's block-size guard so we don't bail on
        // enormous blocks, but still drive the decode on reasonable ones.
        bool bDoWork = true;
        if (nBands > 0)
        {
            int nBlockXSize = 0, nBlockYSize = 0;
            GDALGetBlockSize(GDALGetRasterBand(hDS, 1),
                             &nBlockXSize, &nBlockYSize);
            if (nBlockYSize > 0 &&
                nBlockXSize > 10 * 1024 * 1024 / nBlockYSize)
                bDoWork = false;
        }

        if (bDoWork)
        {
            for (int i = 0; i < nBands; i++)
            {
                GDALRasterBandH hBand = GDALGetRasterBand(hDS, i + 1);
                if (hBand == nullptr)
                    continue;
                GDALDataType eDT = GDALGetRasterDataType(hBand);
                ExerciseBand(hBand, nXSize, nYSize, eDT);
            }
        }

        GDALClose(hDS);
    }

    CPLPopErrorHandler();
    VSIUnlink(MEM_FILENAME);
    return 0;
}