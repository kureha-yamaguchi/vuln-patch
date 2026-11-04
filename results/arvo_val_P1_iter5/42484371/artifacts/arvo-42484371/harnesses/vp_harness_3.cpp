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

// Feed the fuzz bytes to GDAL exactly as the reference harness does:
// write them verbatim into an in-memory file and GDALOpen() it. The MRF
// raw-LERC open path then parses them as a Lerc2 blob, and GDALChecksumImage
// drives GDALRasterIO -> IReadBlock -> LERC_Band::Decompress -> Lerc2::Decode
// -> ReadTiles -> ReadTile -> BitStuffer2::Decode (the H2 site).

static void EnsureInit()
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
    EnsureInit();

    // Keep the reference harness byte-to-API mapping EXACTLY: raw bytes,
    // no prefix consumed, no re-encoding.
    const char *pszFilename = "/vsimem/lerc_h2_test";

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

        // Guard against gigantic block sizes (mirrors reference harness).
        bool bDoWork = true;
        if (nBands > 0)
        {
            int nBlockXSize = 0, nBlockYSize = 0;
            GDALGetBlockSize(GDALGetRasterBand(hDS, 1),
                             &nBlockXSize, &nBlockYSize);
            if (nBlockYSize <= 0 ||
                nBlockXSize > 10 * 1024 * 1024 / nBlockYSize)
                bDoWork = false;
        }

        if (bDoWork)
        {
            const int nXSize = std::min(1024, GDALGetRasterXSize(hDS));
            const int nYSize = std::min(1024, GDALGetRasterYSize(hDS));

            for (int i = 0; i < nBands; i++)
            {
                GDALRasterBandH hBand = GDALGetRasterBand(hDS, i + 1);
                if (hBand == nullptr)
                    continue;

                // --- Anchor: the exact call the reference harness makes,
                //     which drives the recorded PoC into ReadTile. ---
                GDALChecksumImage(hBand, 0, 0, nXSize, nYSize);

                // --- Exploration around the anchor: other public entry
                //     points that funnel the SAME parsed Lerc2 state through
                //     GetLockedBlockRef -> IReadBlock -> Decompress ->
                //     ReadTiles -> ReadTile -> BitStuffer2::Decode along
                //     call paths the checksum path does not take.

                // 1) Statistics: ComputeStatistics -> GetLockedBlockRef.
                {
                    double dfMin = 0, dfMax = 0, dfMean = 0, dfStd = 0;
                    GDALComputeRasterStatistics(hBand, TRUE,
                                                &dfMin, &dfMax,
                                                &dfMean, &dfStd,
                                                nullptr, nullptr);
                }

                // 2) Min/Max: ComputeRasterMinMax -> GetLockedBlockRef.
                {
                    double adfMinMax[2] = {0, 0};
                    GDALComputeRasterMinMax(hBand, TRUE, adfMinMax);
                }

                // 3) Histogram: GetHistogram -> GetLockedBlockRef.
                {
                    GUIntBig anHist[16];
                    memset(anHist, 0, sizeof(anHist));
                    GDALGetRasterHistogramEx(hBand, 0.0, 255.0, 16,
                                             anHist, FALSE, TRUE,
                                             nullptr, nullptr);
                }

                // 4) Direct RasterIO with a non-block-aligned window, a
                //    different route into IRasterIO/GetLockedBlockRef that
                //    re-decodes the same tile blob.
                if (nXSize > 0 && nYSize > 0)
                {
                    const int rx = std::min(nXSize, 64);
                    const int ry = std::min(nYSize, 64);
                    void *pBuf = VSIMalloc(static_cast<size_t>(rx) * ry * 8);
                    if (pBuf != nullptr)
                    {
                        GDALRasterIO(hBand, GF_Read, 0, 0, rx, ry,
                                     pBuf, rx, ry, GDT_Float64, 0, 0);
                        VSIFree(pBuf);
                    }
                }
            }
        }

        GDALClose(hDS);
    }

    CPLPopErrorHandler();

    VSIUnlink(pszFilename);
    return 0;
}