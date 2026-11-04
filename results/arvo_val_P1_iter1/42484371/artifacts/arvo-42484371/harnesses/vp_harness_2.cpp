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

// The recorded PoC is a raw MRF/LERC tile blob beginning with "Lerc2 ".
// The reference harness feeds (data,size) straight into a /vsimem file and
// GDALOpen()s it, then GDALChecksumImage drives the LERC2 decode path into
// Lerc2::ReadTile. We keep that exact bytes-to-API mapping for the main input
// so the seed still reproduces, but before anchoring on the checksum path we
// drive the SAME parsed band through several *other* RasterIO-consuming public
// entry points (ComputeStatistics / ComputeRasterMinMax / GetHistogram / Fill /
// GDALGetRandomRasterSample / direct RasterIO), each of which calls
// GetLockedBlockRef -> IReadBlock -> LERC_Band::Decompress -> Lerc2::Decode ->
// ReadTiles -> ReadTile along a path the reported fix did not necessarily
// harden. These are the "route-in" siblings of GDALChecksumImage.
//
// We also add a metamorphic oracle: a block decoded twice (via two different
// public read APIs, after flushing the cache) must produce identical bytes.
// A correct decoder is deterministic for a fixed input; any disagreement is a
// genuine bug the sanitizer would never flag on its own.

static int g_registered = 0;

static void ensureRegistered()
{
    if (!g_registered)
    {
        CPLSetConfigOption("GDAL_SKIP", "CAD");
        GDALAllRegister();
        g_registered = 1;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0 || size > 10 * 1024 * 1024)
        return 0;

    ensureRegistered();

    const char *pszFilename = "/vsimem/lerc_fuzz_test";

    // SAME mapping as the reference harness: raw bytes -> in-memory file.
    VSILFILE *fp = VSIFileFromMemBuffer(
        pszFilename,
        reinterpret_cast<GByte *>(const_cast<uint8_t *>(data)),
        static_cast<vsi_l_offset>(size), FALSE);
    if (fp)
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hDS = GDALOpen(pszFilename, GA_ReadOnly);
    if (hDS == nullptr)
    {
        CPLPopErrorHandler();
        VSIUnlink(pszFilename);
        return 0;
    }

    const int nBands = std::min(10, GDALGetRasterCount(hDS));

    // Guard against pathological block sizes (mirrors reference harness).
    bool bSane = true;
    if (nBands > 0)
    {
        int nBlockXSize = 0, nBlockYSize = 0;
        GDALGetBlockSize(GDALGetRasterBand(hDS, 1), &nBlockXSize, &nBlockYSize);
        if (nBlockYSize == 0 || nBlockXSize > 10 * 1024 * 1024 / nBlockYSize)
            bSane = false;
    }

    if (bSane)
    {
        for (int iBand = 0; iBand < nBands; iBand++)
        {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, iBand + 1);
            if (hBand == nullptr)
                continue;

            const int nXSize = GDALGetRasterBandXSize(hBand);
            const int nYSize = GDALGetRasterBandYSize(hBand);
            if (nXSize <= 0 || nYSize <= 0)
                continue;

            // Cap the window so we don't do enormous work, but still drive the
            // full LERC2 tile decode for the first block region.
            const int nWinX = std::min(nXSize, 256);
            const int nWinY = std::min(nYSize, 256);

            // ---- EXPLORE: sibling route-ins into GetLockedBlockRef/IReadBlock
            // ---- (all BEFORE the anchored GDALChecksumImage call) --------------

            // 1) ComputeStatistics -> GetLockedBlockRef -> IReadBlock -> Decode
            {
                double dfMin = 0, dfMax = 0, dfMean = 0, dfStd = 0;
                GDALComputeRasterStatistics(hBand, FALSE, &dfMin, &dfMax,
                                            &dfMean, &dfStd, nullptr, nullptr);
            }

            // 2) ComputeRasterMinMax -> GetLockedBlockRef -> IReadBlock
            {
                double adfMinMax[2] = {0, 0};
                GDALComputeRasterMinMax(hBand, FALSE, adfMinMax);
            }

            // 3) GetHistogram -> GetLockedBlockRef -> IReadBlock
            {
                const int nBuckets = 256;
                GUIntBig anHist[256];
                memset(anHist, 0, sizeof(anHist));
                GDALGetRasterHistogramEx(hBand, 0.0, 255.0, nBuckets, anHist,
                                         FALSE, TRUE, nullptr, nullptr);
            }

            // 4) GDALGetRandomRasterSample -> GetLockedBlockRef -> IReadBlock
            {
                const int nSamples = 32;
                float afSamples[32];
                memset(afSamples, 0, sizeof(afSamples));
                GDALGetRandomRasterSample(hBand, nSamples, afSamples);
            }

            // 5) Direct RasterIO (twice, with a cache flush in between) for a
            //    determinism / metamorphic check. Two independent decodes of
            //    the exact same block must agree byte-for-byte.
            {
                const GDALDataType eDT = GDALGetRasterDataType(hBand);
                const int nDTSize = GDALGetDataTypeSizeBytes(eDT);
                if (nDTSize > 0)
                {
                    const size_t nPixels =
                        static_cast<size_t>(nWinX) * static_cast<size_t>(nWinY);
                    const size_t nBytes = nPixels * static_cast<size_t>(nDTSize);
                    if (nBytes > 0 && nBytes < 4 * 1024 * 1024)
                    {
                        void *pBuf1 = VSIMalloc(nBytes);
                        void *pBuf2 = VSIMalloc(nBytes);
                        if (pBuf1 && pBuf2)
                        {
                            memset(pBuf1, 0xA5, nBytes);
                            memset(pBuf2, 0x5A, nBytes);

                            CPLErr e1 = GDALRasterIO(
                                hBand, GF_Read, 0, 0, nWinX, nWinY,
                                pBuf1, nWinX, nWinY, eDT, 0, 0);

                            // Drop cached blocks so the second read actually
                            // re-decodes from the compressed source.
                            GDALFlushRasterCache(hBand);

                            CPLErr e2 = GDALRasterIO(
                                hBand, GF_Read, 0, 0, nWinX, nWinY,
                                pBuf2, nWinX, nWinY, eDT, 0, 0);

                            if (e1 == CE_None && e2 == CE_None)
                            {
                                if (memcmp(pBuf1, pBuf2, nBytes) != 0)
                                {
                                    fprintf(stderr,
                                        "[oracle:lerc_nondeterministic_decode] "
                                        "two reads of identical block disagree "
                                        "(band %d, %dx%d)\n",
                                        iBand + 1, nWinX, nWinY);
                                    std::abort();
                                }
                            }
                        }
                        if (pBuf1) VSIFree(pBuf1);
                        if (pBuf2) VSIFree(pBuf2);
                    }
                }
            }

            // ---- ANCHOR: the known crash path (GDALChecksumImage). On the
            // ---- vulnerable build the PoC faults here in Lerc2::ReadTile. ----
            GDALChecksumImage(hBand, 0, 0,
                              std::min(1024, GDALGetRasterXSize(hDS)),
                              std::min(1024, GDALGetRasterYSize(hDS)));
        }
    }

    GDALClose(hDS);
    CPLPopErrorHandler();
    VSIUnlink(pszFilename);

    return 0;
}