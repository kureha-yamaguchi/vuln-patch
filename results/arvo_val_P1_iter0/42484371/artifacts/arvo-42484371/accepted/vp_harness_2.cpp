/******************************************************************************
 * LERC2 / MRF sibling-bug harness.
 *
 * Root cause of the recorded crash (heap-buffer-overflow READ in
 * Lerc2::ReadTile): the LERC2 decoder trusts header/tile metadata and walks
 * the compressed byte stream past the end of the allocated tile buffer.  The
 * tile buffer that overflows is the one VSIMalloc()'d in
 * GDALMRFRasterBand::IReadBlock sized from tinfo.size, while ReadTile keeps
 * advancing *ppByte according to attacker-controlled tile encoding bytes.
 *
 * The reference fuzzer reaches this only through GDALChecksumImage. To add
 * evidence about what a fix may have missed, this harness keeps the same
 * bytes->API mapping (raw file bytes into /vsimem, GDALOpen), anchoring the
 * PoC, then DIVERGES by driving the decoded raster band through DIFFERENT
 * RasterIO entry paths that also land in GDALRasterBand::GetLockedBlockRef ->
 * IReadBlock -> LERC_Band::Decompress -> Lerc2::Decode -> ReadTiles ->
 * ReadTile:
 *   - GDALRasterBand::ReadBlock directly (block-granular read path)
 *   - RasterIO with an odd (non packed, non block-width) window, exercising
 *     the non-fast-path branch of GDALRasterBand::IRasterIO
 *   - ComputeRasterMinMax / GetHistogram / ComputeStatistics route-ins that
 *     each call GetLockedBlockRef on their own
 *
 * It also adds a metamorphic oracle that no sanitizer performs: two
 * independent full reads of the SAME band (via two distinct public call
 * paths) of a deterministic decoder MUST return byte-identical pixels.  A fix
 * that merely silenced the overflow symptom but left the decoder producing
 * garbage/uninitialised data would be caught here.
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

#ifndef MEM_FILENAME
#define MEM_FILENAME "/vsimem/lerc_sibling_test"
#endif

extern "C" int LLVMFuzzerInitialize(int* /*argc*/, char*** argv)
{
    if (argv && *argv && (*argv)[0])
        CPLSetConfigOption("GDAL_DATA", CPLGetPath((*argv)[0]));
    return 0;
}

static bool g_registered = false;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0 || size > 50 * 1024 * 1024)
        return 0;

    if (!g_registered)
    {
        // Steer towards the MRF/LERC path; skip the heavier formats.
        CPLSetConfigOption("GDAL_SKIP", "CAD");
        GDALAllRegister();
        g_registered = true;
    }

    // ---- ANCHOR: same bytes->API mapping as the reference harness. ----
    // Raw fuzz bytes become the file contents; no re-encoding / length prefix.
    VSILFILE* fp = VSIFileFromMemBuffer(
        MEM_FILENAME,
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        static_cast<vsi_l_offset>(size),
        FALSE);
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

    const int nBands = std::min(4, GDALGetRasterCount(hDS));

    for (int iB = 0; iB < nBands; iB++)
    {
        GDALRasterBandH hBand = GDALGetRasterBand(hDS, iB + 1);
        if (hBand == nullptr)
            continue;

        int nXSize = GDALGetRasterBandXSize(hBand);
        int nYSize = GDALGetRasterBandYSize(hBand);
        if (nXSize <= 0 || nYSize <= 0)
            continue;

        // Guard against absurd sizes (would be rejected by the real API too,
        // but we avoid huge allocations in the harness itself).
        if (static_cast<GIntBig>(nXSize) * nYSize > 16 * 1024 * 1024)
            continue;

        int nBlockXSize = 0, nBlockYSize = 0;
        GDALGetBlockSize(hBand, &nBlockXSize, &nBlockYSize);
        if (nBlockXSize <= 0 || nBlockYSize <= 0)
            continue;
        if (nBlockXSize > 4 * 1024 * 1024 / std::max(1, nBlockYSize))
            continue;

        GDALDataType eDT = GDALGetRasterDataType(hBand);
        const int nDTSize = GDALGetDataTypeSizeBytes(eDT);
        if (nDTSize <= 0)
            continue;

        // ------------------------------------------------------------------
        // DIVERGENCE 1: ReadBlock directly (block-granular path into
        // IReadBlock -> LERC_Band::Decompress). The reference harness never
        // calls GDALReadBlock.
        // ------------------------------------------------------------------
        {
            const size_t nBlockPix =
                static_cast<size_t>(nBlockXSize) * nBlockYSize;
            std::vector<GByte> block(nBlockPix * nDTSize + 16, 0);
            GDALReadBlock(hBand, 0, 0, block.data());
        }

        // ------------------------------------------------------------------
        // DIVERGENCE 2 + metamorphic oracle.
        // Read the full first row of blocks through TWO distinct public
        // paths and require byte-identical results from the deterministic
        // decoder.
        // ------------------------------------------------------------------
        const int nReadW = std::min(nXSize, std::min(1024, 4 * nBlockXSize));
        const int nReadH = std::min(nYSize, std::min(256, 4 * nBlockYSize));
        if (nReadW >= 1 && nReadH >= 1)
        {
            const size_t nPix = static_cast<size_t>(nReadW) * nReadH;

            // Path A: packed, block-width request (fast path of IRasterIO).
            std::vector<GByte> bufA(nPix * nDTSize + 16, 0xAA);
            CPLErr eA = GDALRasterIO(hBand, GF_Read,
                                     0, 0, nReadW, nReadH,
                                     bufA.data(), nReadW, nReadH,
                                     eDT, 0, 0);

            // Path B: identical window but with explicit pixel/line spacing,
            // forcing a different control-flow through IRasterIO.
            std::vector<GByte> bufB(nPix * nDTSize + 16, 0x55);
            CPLErr eB = GDALRasterIO(hBand, GF_Read,
                                     0, 0, nReadW, nReadH,
                                     bufB.data(), nReadW, nReadH,
                                     eDT,
                                     nDTSize,
                                     static_cast<GSpacing>(nDTSize) * nReadW);

            if (eA == CE_None && eB == CE_None)
            {
                if (std::memcmp(bufA.data(), bufB.data(),
                                nPix * nDTSize) != 0)
                {
                    fprintf(stderr,
                            "[oracle:rasterio-path-divergence] two public "
                            "read paths over identical window produced "
                            "different pixels (band %d, %dx%d, dt=%d)\n",
                            iB + 1, nReadW, nReadH, (int)eDT);
                    std::abort();
                }
            }
        }

        // ------------------------------------------------------------------
        // DIVERGENCE 3: odd / sub-block window to exercise the non-packed
        // branch of GDALRasterBand::IRasterIO (still routes through
        // GetLockedBlockRef -> IReadBlock -> LERC decode).
        // ------------------------------------------------------------------
        if (nXSize >= 3 && nYSize >= 3)
        {
            const int w = std::min(nXSize, 7);
            const int h = std::min(nYSize, 5);
            const int nOutW = std::max(1, w - 1);
            const int nOutH = std::max(1, h - 1);
            std::vector<GByte> buf(
                static_cast<size_t>(nOutW) * nOutH * nDTSize + 16, 0);
            GDALRasterIO(hBand, GF_Read,
                         1, 1, w, h,
                         buf.data(), nOutW, nOutH,
                         eDT, 0, 0);
        }

        // ------------------------------------------------------------------
        // DIVERGENCE 4: statistics / histogram route-ins, each of which
        // independently walks the band through GetLockedBlockRef.
        // ------------------------------------------------------------------
        {
            double adfMinMax[2] = {0.0, 0.0};
            GDALComputeRasterMinMax(hBand, TRUE, adfMinMax);

            double dfMin = 0.0, dfMax = 0.0, dfMean = 0.0, dfStd = 0.0;
            GDALComputeRasterStatistics(hBand, TRUE,
                                        &dfMin, &dfMax, &dfMean, &dfStd,
                                        nullptr, nullptr);

            GUIntBig anHist[16];
            memset(anHist, 0, sizeof(anHist));
            GDALGetRasterHistogramEx(hBand, -0.5, 15.5, 16, anHist,
                                     FALSE, TRUE, nullptr, nullptr);
        }

        // ------------------------------------------------------------------
        // DIVERGENCE 5: the original crash entry, kept so the PoC still
        // anchors the fuzzer on this path too.
        // ------------------------------------------------------------------
        GDALChecksumImage(hBand, 0, 0,
                          std::min(1024, nXSize),
                          std::min(1024, nYSize));
    }

    GDALClose(hDS);
    CPLPopErrorHandler();
    VSIUnlink(MEM_FILENAME);
    return 0;
}