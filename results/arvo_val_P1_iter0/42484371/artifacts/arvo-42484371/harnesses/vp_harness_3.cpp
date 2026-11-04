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

// Anchor: the recorded PoC is a raw MRF/LERC tile blob fed to GDALOpen via
// a /vsimem file, exactly as the reference harness does. We keep that
// bytes->API mapping intact so the seed stays valid, then diverge:
// instead of only GDALChecksumImage (the already-covered crash path that
// enters ReadTile via GDALRasterIO), we drive the SAME decoded block through
// a variety of other GDALRasterBand entry points that all funnel into
// GetLockedBlockRef -> IReadBlock -> LERC_Band::Decompress ->
// Lerc2::Decode -> ReadTiles -> ReadTile. These sibling entry paths
// (Fill, GetHistogram, ComputeStatistics, ComputeRasterMinMax,
// GetRandomRasterSample, direct RasterIO with odd windows) were never fuzzed
// and are listed as uncovered route-ins for the same root cause.

static const char* MEM_FILENAME = "/vsimem/lerc_sibling_test";

static bool g_registered = false;

extern "C" int LLVMFuzzerInitialize(int* /*argc*/, char*** /*argv*/)
{
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0 || size > (16 * 1024 * 1024))
        return 0;

    if (!g_registered)
    {
        // Mirror reference harness setup: skip CAD, register all drivers.
        CPLSetConfigOption("GDAL_SKIP", "CAD");
        GDALAllRegister();
        g_registered = true;
    }

    // Same byte->buffer mapping as the reference harness: write the raw
    // fuzz bytes verbatim into a /vsimem file, no length prefix, no re-encode.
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

    // Guard against absurd block geometries (same spirit as reference
    // harness's bDoCheckSum guard) so we don't spuriously OOM.
    bool bProceed = true;
    if (nBands > 0)
    {
        int nBlockXSize = 0, nBlockYSize = 0;
        GDALGetBlockSize(GDALGetRasterBand(hDS, 1), &nBlockXSize, &nBlockYSize);
        if (nBlockYSize <= 0 || nBlockXSize <= 0)
            bProceed = false;
        else if (nBlockXSize > 10 * 1024 * 1024 / nBlockYSize)
            bProceed = false;
    }

    if (bProceed)
    {
        const int nXSizeDS = GDALGetRasterXSize(hDS);
        const int nYSizeDS = GDALGetRasterYSize(hDS);

        // Clamp request windows exactly like the checksum harness.
        const int nXReq = std::min(1024, nXSizeDS);
        const int nYReq = std::min(1024, nYSizeDS);

        // Use the first fuzz byte (which also seeds the LERC header "Lerc2"
        // tag region) to pick WHICH sibling entry path to drive this time.
        // The fuzzer's mutations of the PoC will walk across these modes.
        const unsigned selector = data[0];

        for (int i = 0; i < nBands && nXReq > 0 && nYReq > 0; i++)
        {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, i + 1);
            if (hBand == nullptr)
                continue;

            switch (selector % 7)
            {
                case 0:
                {
                    // Sibling route-in: ComputeStatistics ->
                    // GetLockedBlockRef -> IReadBlock -> LERC decode.
                    double dfMin = 0, dfMax = 0, dfMean = 0, dfStdDev = 0;
                    GDALComputeRasterStatistics(
                        hBand, FALSE, &dfMin, &dfMax, &dfMean, &dfStdDev,
                        nullptr, nullptr);
                    break;
                }
                case 1:
                {
                    // Sibling route-in: ComputeRasterMinMax.
                    double adfMinMax[2] = {0, 0};
                    GDALComputeRasterMinMax(hBand, FALSE, adfMinMax);
                    break;
                }
                case 2:
                {
                    // Sibling route-in: GetHistogram.
                    GUIntBig anHist[256];
                    memset(anHist, 0, sizeof(anHist));
                    GDALGetRasterHistogramEx(
                        hBand, -0.5, 255.5, 256, anHist,
                        /*bIncludeOutOfRange=*/TRUE,
                        /*bApproxOK=*/FALSE, nullptr, nullptr);
                    break;
                }
                case 3:
                {
                    // Sibling route-in: GetRandomRasterSample.
                    const int nSamples = 32;
                    float afSamp[32];
                    memset(afSamp, 0, sizeof(afSamp));
                    GDALGetRandomRasterSample(hBand, nSamples, afSamp);
                    break;
                }
                case 4:
                {
                    // Direct RasterIO with an odd (non-block-aligned) window,
                    // exercising the general IRasterIO copy path rather than
                    // the packed fast-path that GDALChecksumImage hits.
                    const int w = std::min(3, nXReq);
                    const int h = std::min(3, nYReq);
                    if (w >= 1 && h >= 1)
                    {
                        std::vector<GByte> buf(
                            static_cast<size_t>(w) * h);
                        GDALRasterIO(hBand, GF_Read,
                                     0, 0, w, h,
                                     buf.data(), w, h,
                                     GDT_Byte, 0, 0);
                    }
                    break;
                }
                case 5:
                {
                    // RasterIO with downsampling buffer (nBuf != nSize) ->
                    // another distinct IRasterIO internal branch.
                    if (nXReq >= 2 && nYReq >= 2)
                    {
                        const int bw = std::max(1, nXReq / 2);
                        const int bh = std::max(1, nYReq / 2);
                        std::vector<GByte> buf(
                            static_cast<size_t>(bw) * bh);
                        GDALRasterIO(hBand, GF_Read,
                                     0, 0, nXReq, nYReq,
                                     buf.data(), bw, bh,
                                     GDT_Byte, 0, 0);
                    }
                    break;
                }
                default:
                {
                    // Anchor path: the originally reported entry via
                    // GDALChecksumImage. Kept so the seed always drives the
                    // known-reachable decode, while mutations explore above.
                    GDALChecksumImage(hBand, 0, 0, nXReq, nYReq);
                    break;
                }
            }

            // Metamorphic / consistency oracle on the decoder output:
            // read the same top-left pixel twice (second time it comes from
            // the block cache). A correct decoder must return the SAME value
            // for the same coordinate across repeated reads. If the LERC tile
            // decode wrote out-of-range / nondeterministic data due to the
            // ReadTile buffer-sizing bug being masked instead of fixed, these
            // can disagree.
            if (nXReq >= 1 && nYReq >= 1)
            {
                GByte v1 = 0, v2 = 0;
                CPLErr e1 = GDALRasterIO(hBand, GF_Read, 0, 0, 1, 1,
                                         &v1, 1, 1, GDT_Byte, 0, 0);
                CPLErr e2 = GDALRasterIO(hBand, GF_Read, 0, 0, 1, 1,
                                         &v2, 1, 1, GDT_Byte, 0, 0);
                if (e1 == CE_None && e2 == CE_None && v1 != v2)
                {
                    fprintf(stderr,
                            "[oracle:reread-mismatch] band %d pixel (0,0) "
                            "changed across identical reads: %u != %u\n",
                            i + 1, (unsigned)v1, (unsigned)v2);
                    std::abort();
                }
            }
        }
    }

    CPLPopErrorHandler();
    GDALClose(hDS);
    VSIUnlink(MEM_FILENAME);
    return 0;
}