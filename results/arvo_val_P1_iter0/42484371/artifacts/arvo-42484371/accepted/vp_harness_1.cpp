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

// Anchor + explore harness for the LERC2 ReadTile heap-buffer-overflow.
//
// Root cause: LercNS::Lerc2::ReadTile() trusts tile/pixel geometry and the
// bit-stuffed source stream without validating that the decoded data actually
// fits the destination buffer that GDALMRFRasterBand::IReadBlock allocated and
// sized from the (attacker-controlled) header. Any path that drives a crafted
// MRF/LERC blob through GDALRasterBand IO into Lerc2::Decode -> ReadTiles ->
// ReadTile can over-read.
//
// We keep the reference harness's bytes->API mapping (the PoC is a file blob
// written to /vsimem and opened with GDALOpen), so the recorded PoC remains a
// valid seed, then we EXPLORE by driving the opened dataset through several
// RasterIO-based public entry points that all funnel into GetLockedBlockRef ->
// IReadBlock -> LERC decode: GDALChecksumImage, GDALRasterIO (direct block
// reads), ComputeRasterMinMax, GetHistogram, and random sampling.

static int gRegistered = 0;

static void EnsureRegistered()
{
    if (!gRegistered)
    {
        CPLSetConfigOption("GDAL_SKIP", "CAD");
        GDALAllRegister();
        gRegistered = 1;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0 || size > (16 * 1024 * 1024))
        return 0;

    EnsureRegistered();

    const char *pszFilename = "/vsimem/lerc_fuzz_input";

    // Same bytes->API mapping as the reference harness: raw blob into a
    // memory file, no length prefix, no re-encoding.
    VSILFILE *fp = VSIFileFromMemBuffer(
        pszFilename,
        reinterpret_cast<GByte *>(const_cast<uint8_t *>(data)),
        static_cast<vsi_l_offset>(size),
        FALSE);
    if (fp == nullptr)
        return 0;
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hDS = GDALOpen(pszFilename, GA_ReadOnly);
    if (hDS != nullptr)
    {
        const int nBands = std::min(10, GDALGetRasterCount(hDS));

        // Guard against absurd block sizes like the reference harness does, to
        // avoid pure OOM noise but still exercise the decode path.
        bool bDoWork = true;
        if (nBands > 0)
        {
            int nBlockXSize = 0, nBlockYSize = 0;
            GDALGetBlockSize(GDALGetRasterBand(hDS, 1),
                             &nBlockXSize, &nBlockYSize);
            if (nBlockYSize <= 0 ||
                nBlockXSize > 10 * 1024 * 1024 / std::max(1, nBlockYSize))
                bDoWork = false;
        }

        if (bDoWork)
        {
            const int nXSize = GDALGetRasterXSize(hDS);
            const int nYSize = GDALGetRasterYSize(hDS);
            const int nUseX = std::min(1024, nXSize);
            const int nUseY = std::min(1024, nYSize);

            for (int i = 0; i < nBands && nUseX > 0 && nUseY > 0; i++)
            {
                GDALRasterBandH hBand = GDALGetRasterBand(hDS, i + 1);
                if (hBand == nullptr)
                    continue;

                // (1) ANCHOR: the exact path the PoC crashed on.
                GDALChecksumImage(hBand, 0, 0, nUseX, nUseY);

                // (2) EXPLORE: direct block-aligned RasterIO reads, driving
                // GetLockedBlockRef -> IReadBlock -> Lerc2::Decode through a
                // different caller than GDALChecksumImage's line-at-a-time IO.
                {
                    int nBX = 0, nBY = 0;
                    GDALGetBlockSize(hBand, &nBX, &nBY);
                    if (nBX > 0 && nBY > 0 &&
                        nBX <= 4096 && nBY <= 4096)
                    {
                        const GDALDataType eDT = GDALGetRasterDataType(hBand);
                        const int nDTSize = GDALGetDataTypeSizeBytes(eDT);
                        if (nDTSize > 0)
                        {
                            const size_t nPix =
                                static_cast<size_t>(nBX) *
                                static_cast<size_t>(nBY);
                            void *pBuf = VSIMalloc(nPix *
                                                   static_cast<size_t>(nDTSize));
                            if (pBuf != nullptr)
                            {
                                const int rX = std::min(nBX, nUseX);
                                const int rY = std::min(nBY, nUseY);
                                if (rX > 0 && rY > 0)
                                {
                                    GDALRasterIO(hBand, GF_Read,
                                                 0, 0, rX, rY,
                                                 pBuf, rX, rY,
                                                 eDT, 0, 0);
                                }
                                VSIFree(pBuf);
                            }
                        }
                    }
                }

                // (3) EXPLORE: statistics/min-max path (another caller chain
                // into GetLockedBlockRef -> IReadBlock).
                {
                    double adfMinMax[2] = {0.0, 0.0};
                    GDALComputeRasterMinMax(hBand, TRUE, adfMinMax);
                }

                // (4) EXPLORE: histogram path, also funnels through block IO.
                {
                    GUIntBig anHist[16];
                    memset(anHist, 0, sizeof(anHist));
                    GDALGetRasterHistogramEx(hBand, 0.0, 255.0, 16, anHist,
                                             FALSE, TRUE, nullptr, nullptr);
                }

                // (5) EXPLORE: random raster sampling, yet another IO caller.
                {
                    const int nSamples = 16;
                    float afSamples[16];
                    memset(afSamples, 0, sizeof(afSamples));
                    GDALGetRandomRasterSample(hBand, nSamples, afSamples);
                }
            }
        }

        GDALClose(hDS);
    }

    CPLPopErrorHandler();

    VSIUnlink(pszFilename);

    return 0;
}