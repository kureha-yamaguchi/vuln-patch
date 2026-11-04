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

// New-route LERC2 Huffman (H3) harness.
//
// The accepted harnesses in this set reach the LERC2 decode region only
// through GDALChecksumImage -> GDALRasterIO.  This harness instead opens
// NEW routes into GDALRasterBand::GetLockedBlockRef -> IReadBlock ->
// LERC_Band::Decompress -> Lerc2::Decode -> Lerc2::ReadTiles ->
// Lerc2::DecodeHuffman by driving the same parsed dataset through the
// not-yet-exercised public entry points:
//   GDALGetRasterHistogram   -> GDALRasterBand::GetHistogram
//   GDALComputeRasterMinMax  -> GDALRasterBand::ComputeRasterMinMax
//   GDALComputeBandStats     -> GDALRasterBand::ComputeStatistics-style path
// Each of these pulls raster blocks through GetLockedBlockRef, exactly the
// decode machinery the crash lives in, but via callers GDALChecksumImage
// never uses.
//
// The LERC2-into-Huffman branch is taken only when the header says
// dt==Byte, version>1, maxZError==0.5, zMin!=zMax, readDataOneSweep==0,
// and the first per-tile flag byte is 0x01.  We leave those fields under
// fuzzer control: the bytes-to-API mapping is identical to the reference
// harness (raw (data,size) -> /vsimem -> GDALOpen), so the recorded PoC
// seeds cleanly and mutations drive the Huffman code-table / data bytes.

static void EnsureInit()
{
    static bool inited = false;
    if (!inited)
    {
        CPLSetConfigOption("GDAL_SKIP", "CAD");
        GDALAllRegister();
        inited = true;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    // Keep per-input work bounded.
    if (size == 0 || size > (size_t)(16 * 1024 * 1024))
        return 0;

    const char *pszFilename = "/vsimem/lerc2_huffman_test";

    // Same bytes-to-API mapping as the reference harness: hand the raw
    // (data,size) to GDAL as a file image, no re-encoding, no length prefix.
    VSILFILE *fp = VSIFileFromMemBuffer(
        pszFilename,
        reinterpret_cast<GByte *>(const_cast<uint8_t *>(data)),
        static_cast<vsi_l_offset>(size),
        FALSE);
    if (fp == nullptr)
        return 0;
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hDS = nullptr;
    try
    {
        hDS = GDALOpen(pszFilename, GA_ReadOnly);
    }
    catch (...)
    {
        CPLPopErrorHandler();
        VSIUnlink(pszFilename);
        return 0;
    }

    if (hDS == nullptr)
    {
        CPLPopErrorHandler();
        VSIUnlink(pszFilename);
        return 0;
    }

    try
    {
        const int nBands = std::min(10, GDALGetRasterCount(hDS));

        // Guard against absurd block geometry to keep the harness fast.
        bool bProceed = true;
        if (nBands > 0)
        {
            int nBlockXSize = 0, nBlockYSize = 0;
            GDALGetBlockSize(GDALGetRasterBand(hDS, 1),
                             &nBlockXSize, &nBlockYSize);
            if (nBlockYSize <= 0 ||
                nBlockXSize > 10 * 1024 * 1024 / nBlockYSize)
                bProceed = false;
        }

        if (bProceed)
        {
            for (int i = 0; i < nBands; i++)
            {
                GDALRasterBandH hBand = GDALGetRasterBand(hDS, i + 1);
                if (hBand == nullptr)
                    continue;

                const int nXSize = std::min(1024, GDALGetRasterXSize(hDS));
                const int nYSize = std::min(1024, GDALGetRasterYSize(hDS));
                if (nXSize < 1 || nYSize < 1)
                    continue;

                // ----- Route 1: GDALGetRasterHistogram -----
                // Pulls every block through GetLockedBlockRef -> IReadBlock
                // -> LERC_Band::Decompress -> Lerc2::Decode, a caller
                // GDALChecksumImage does not use.
                {
                    const int nBuckets = 256;
                    GUIntBig anHist[256];
                    memset(anHist, 0, sizeof(anHist));
                    GDALGetRasterHistogramEx(
                        hBand,
                        0.0, 255.0,
                        nBuckets,
                        anHist,
                        /*bIncludeOutOfRange=*/TRUE,
                        /*bApproxOK=*/FALSE,
                        GDALDummyProgress, nullptr);
                }

                // ----- Route 2: GDALComputeRasterMinMax -----
                // Another distinct caller of GetLockedBlockRef.
                {
                    double adfMinMax[2] = {0.0, 0.0};
                    GDALComputeRasterMinMax(hBand, /*bApproxOK=*/FALSE,
                                            adfMinMax);
                }

                // ----- Route 3: GDALComputeBandStats -----
                // Statistics path, yet another GetLockedBlockRef caller,
                // again independent of the checksum route.
                {
                    double dfMean = 0.0, dfStdDev = 0.0;
                    GDALComputeBandStats(hBand, /*nSampleStep=*/1,
                                         &dfMean, &dfStdDev,
                                         GDALDummyProgress, nullptr);
                }

                // ----- Anchor: reproduce the original crash route last -----
                // After the new routes have driven the decode on the fixed
                // build, still exercise the known checksum path so the PoC
                // continues to reach the faulting site on the vulnerable
                // build.
                {
                    GDALChecksumImage(hBand, 0, 0, nXSize, nYSize);
                }
            }
        }
    }
    catch (...)
    {
        // Library threw; swallow it like the project's own fuzzer would.
        GDALClose(hDS);
        CPLPopErrorHandler();
        VSIUnlink(pszFilename);
        return 0;
    }

    GDALClose(hDS);
    CPLPopErrorHandler();
    VSIUnlink(pszFilename);
    return 0;
}