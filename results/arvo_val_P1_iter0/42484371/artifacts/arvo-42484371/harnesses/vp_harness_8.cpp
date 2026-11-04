#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_vsi.h"
#include "gdal_alg.h"
#include "gdal_frmts.h"

// Sibling-probe harness for the LERC2 ReadTile heap-buffer-overflow.
//
// Anchor: same bytes-to-API mapping as the reference gdal_fuzzer.cpp — the
// raw (data,size) blob is installed as an in-memory MRF file and opened by
// GDAL. The recorded PoC (an "Lerc2 Cnt..." MRF tile) therefore still drives
// the exact same parse path into Lerc2::Decode -> ReadTiles -> ReadTile.
//
// Divergence from the reference harness: instead of only driving
// GDALChecksumImage (the already-found path via GDALRasterIO), we exercise
// the *other* public entry points into GDALRasterBand::GetLockedBlockRef and
// hence into GDALMRFRasterBand::IReadBlock / LERC_Band::Decompress /
// Lerc2::ReadTile:
//
//   - GDALGetRandomRasterSample  -> GetLockedBlockRef
//   - GDALRasterBandGetHistogram -> GetLockedBlockRef
//   - GDALComputeRasterMinMax    -> GetLockedBlockRef
//   - GDALComputeBandStats       -> GetLockedBlockRef
//   - block-wise GDALRasterIO    -> GetLockedBlockRef (different window/order)
//
// Each of these is a distinct call path into the un-hardened ReadTile frame,
// any of which can reproduce the sibling overflow if the tile decode reads
// past its allocation regardless of which reader triggered the block load.
//
// Metamorphic oracle: a correct decode of the same tile must be deterministic.
// We checksum the first band twice (forcing a block re-read between them by
// flushing the dataset cache) and abort if the two agree-able results differ,
// which would indicate the decoder read uninitialised / out-of-bounds memory
// whose contents varied between reads.

static bool g_registered = false;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 16)
        return 0;

    if (!g_registered) {
        CPLSetConfigOption("GDAL_SKIP", "CAD");
        GDALAllRegister();
        g_registered = true;
    }

    CPLPushErrorHandler(CPLQuietErrorHandler);

    const char *pszFilename = "/vsimem/lerc_sibling_test";

    // Same byte mapping as the reference harness: raw blob -> mem file.
    VSILFILE *fp = VSIFileFromMemBuffer(
        pszFilename,
        reinterpret_cast<GByte *>(const_cast<uint8_t *>(data)),
        static_cast<vsi_l_offset>(size), FALSE);
    if (fp)
        VSIFCloseL(fp);

    GDALDatasetH hDS = GDALOpen(pszFilename, GA_ReadOnly);
    if (hDS == nullptr) {
        CPLPopErrorHandler();
        VSIUnlink(pszFilename);
        return 0;
    }

    const int nBands = GDALGetRasterCount(hDS);
    const int nXSize = GDALGetRasterXSize(hDS);
    const int nYSize = GDALGetRasterYSize(hDS);

    // Guard against pathological dimensions that only exercise OOM, not the
    // decode path we care about.
    if (nBands > 0 && nXSize > 0 && nYSize > 0 &&
        (int64_t)nXSize * nYSize <= 16 * 1024 * 1024) {

        const int nBandsToTry = nBands < 4 ? nBands : 4;

        for (int b = 1; b <= nBandsToTry; b++) {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, b);
            if (hBand == nullptr)
                continue;

            // --- Path 1: GDALGetRandomRasterSample -> GetLockedBlockRef ---
            {
                int nSamples = 32;
                float *pafSamples =
                    static_cast<float *>(VSIMalloc(sizeof(float) * nSamples));
                if (pafSamples) {
                    GDALGetRandomRasterSample(hBand, nSamples, pafSamples);
                    VSIFree(pafSamples);
                }
            }

            // --- Path 2: histogram -> GetLockedBlockRef ---
            {
                int anHist[32];
                memset(anHist, 0, sizeof(anHist));
                GDALGetRasterHistogram(hBand, -0.5, 255.5, 32, anHist,
                                       FALSE, TRUE, GDALDummyProgress,
                                       nullptr);
            }

            // --- Path 3: min/max -> GetLockedBlockRef ---
            {
                double adfMinMax[2] = {0.0, 0.0};
                GDALComputeRasterMinMax(hBand, FALSE, adfMinMax);
            }

            // --- Path 4: band statistics -> GetLockedBlockRef ---
            {
                double dfMin = 0, dfMax = 0, dfMean = 0, dfStd = 0;
                GDALComputeBandStats(hBand, 1, &dfMean, &dfStd,
                                     GDALDummyProgress, nullptr);
                (void)dfMin;
                (void)dfMax;
            }

            // --- Path 5: direct block-wise RasterIO window, different order ---
            {
                int nBlockX = 0, nBlockY = 0;
                GDALGetBlockSize(hBand, &nBlockX, &nBlockY);
                if (nBlockX > 0 && nBlockY > 0 &&
                    nBlockX <= nXSize && nBlockY <= nYSize) {
                    const int rw = nBlockX < 64 ? nBlockX : 64;
                    const int rh = nBlockY < 64 ? nBlockY : 64;
                    size_t nBuf = (size_t)rw * rh * sizeof(double);
                    void *pBuf = VSIMalloc(nBuf);
                    if (pBuf) {
                        GDALRasterIO(hBand, GF_Read, 0, 0, rw, rh,
                                     pBuf, rw, rh, GDT_Float64, 0, 0);
                        VSIFree(pBuf);
                    }
                }
            }
        }

        // --- Metamorphic oracle on band 1: deterministic decode ---
        if (nBandsToTry >= 1) {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, 1);
            if (hBand) {
                const int csX = nXSize < 256 ? nXSize : 256;
                const int csY = nYSize < 256 ? nYSize : 256;
                if (csX > 0 && csY > 0) {
                    int nCks1 = GDALChecksumImage(hBand, 0, 0, csX, csY);
                    // Force the cached block to be dropped so the tile is
                    // decoded again from the compressed source.
                    GDALFlushCache(hDS);
                    int nCks2 = GDALChecksumImage(hBand, 0, 0, csX, csY);

                    if (nCks1 != nCks2) {
                        fprintf(stderr,
                                "[oracle:lerc-nondeterministic-decode] "
                                "checksum differs between two decodes of the "
                                "same tile: %d vs %d\n",
                                nCks1, nCks2);
                        std::abort();
                    }
                }
            }
        }
    }

    GDALClose(hDS);
    CPLPopErrorHandler();
    VSIUnlink(pszFilename);
    return 0;
}