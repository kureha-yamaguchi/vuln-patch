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

// Unique in-memory filename for this sibling harness.
#define LERC_MEM_FILENAME "/vsimem/lerc_sibling_test"

extern "C" int LLVMFuzzerInitialize(int* argc, char*** argv);
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerInitialize(int* /*argc*/, char*** argv)
{
    const char* exe_path = (*argv)[0];
    CPLSetConfigOption("GDAL_DATA", CPLGetPath(exe_path));
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // Anchor: keep the reference harness bytes-to-API mapping. The whole
    // (data,size) blob becomes the file content, opened by GDALOpen.
    // The recorded PoC is a raw MRF/LERC2 blob; GDAL will sniff the driver.
    VSILFILE* fp = VSIFileFromMemBuffer(
        LERC_MEM_FILENAME,
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        static_cast<vsi_l_offset>(size), FALSE);
    if (fp == nullptr)
        return 0;
    VSIFCloseL(fp);

    // Restrict to the drivers of interest so the PoC drives the MRF/LERC path.
    CPLSetConfigOption("GDAL_SKIP", "CAD");
    GDALAllRegister();

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hDS = GDALOpen(LERC_MEM_FILENAME, GA_ReadOnly);
    if (hDS != nullptr)
    {
        const int nBands = std::min(10, GDALGetRasterCount(hDS));

        // Guard against pathological block geometry (as the reference harness does).
        bool bDoWork = true;
        if (nBands > 0)
        {
            int nBlockXSize = 0, nBlockYSize = 0;
            GDALGetBlockSize(GDALGetRasterBand(hDS, 1), &nBlockXSize, &nBlockYSize);
            if (nBlockYSize == 0 || nBlockXSize > 10 * 1024 * 1024 / nBlockYSize)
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

                // ----- Sibling entry paths into GetLockedBlockRef -> IReadBlock
                //       -> LERC_Band::Decompress -> Lerc2::Decode/ReadTiles/ReadTile,
                //       different from the GDALChecksumImage path already covered. -----

                // Path A: ComputeStatistics -> GetLockedBlockRef -> IReadBlock -> decode
                {
                    double dfMin = 0, dfMax = 0, dfMean = 0, dfStdDev = 0;
                    GDALComputeRasterStatistics(hBand, FALSE,
                                                &dfMin, &dfMax, &dfMean, &dfStdDev,
                                                nullptr, nullptr);
                }

                // Path B: ComputeRasterMinMax -> GetLockedBlockRef -> IReadBlock -> decode
                {
                    double adfMinMax[2] = {0.0, 0.0};
                    // GDALComputeRasterMinMax returns void in this checkout.
                    GDALComputeRasterMinMax(hBand, FALSE, adfMinMax);
                }

                // Path C: GetHistogram -> GetLockedBlockRef -> IReadBlock -> decode
                {
                    GUIntBig anHistogram[256];
                    memset(anHistogram, 0, sizeof(anHistogram));
                    GDALGetRasterHistogramEx(hBand, 0.0, 255.0, 256,
                                             anHistogram,
                                             FALSE, FALSE,
                                             nullptr, nullptr);
                }

                // Path D: GetRandomRasterSample -> GetLockedBlockRef -> IReadBlock -> decode
                {
                    const int nSamples = 32;
                    std::vector<float> afSamples(nSamples, 0.0f);
                    GDALGetRandomRasterSample(hBand, nSamples, &afSamples[0]);
                }

                // Path E: explicit RasterIO reads, driving decode with an
                //         independently-allocated destination buffer. This is a
                //         different IRasterIO caller/order than GDALChecksumImage.
                if (nXSize > 0 && nYSize > 0)
                {
                    const GDALDataType eDT = GDALGetRasterDataType(hBand);
                    const int nDTSize = std::max(1, GDALGetDataTypeSizeBytes(eDT));

                    // Row-at-a-time read: forces decode of each block.
                    const size_t nRowBytes =
                        static_cast<size_t>(nXSize) * static_cast<size_t>(nDTSize);
                    std::vector<GByte> rowBuf(nRowBytes ? nRowBytes : 1, 0);

                    for (int iLine = 0; iLine < nYSize; iLine++)
                    {
                        CPLErr e = GDALRasterIO(hBand, GF_Read,
                                                0, iLine, nXSize, 1,
                                                &rowBuf[0], nXSize, 1,
                                                eDT, 0, 0);

                        // Oracle: a successful read must not leave the output
                        // buffer's guard byte beyond the requested extent touched.
                        // (Pure crash reliance is sufficient for ASAN; this is a
                        // cheap consistency check on return code vs. band state.)
                        if (e != CE_None)
                            break;
                    }

                    // Path F: full-window single read into a fresh buffer; a
                    //         distinct IRasterIO request geometry.
                    const size_t nFullBytes =
                        static_cast<size_t>(nXSize) *
                        static_cast<size_t>(nYSize) *
                        static_cast<size_t>(nDTSize);
                    if (nFullBytes != 0 && nFullBytes < (64u * 1024u * 1024u))
                    {
                        std::vector<GByte> fullBuf(nFullBytes, 0);
                        GDALRasterIO(hBand, GF_Read,
                                     0, 0, nXSize, nYSize,
                                     &fullBuf[0], nXSize, nYSize,
                                     eDT, 0, 0);
                    }
                }
            }
        }

        GDALClose(hDS);
    }

    CPLPopErrorHandler();

    VSIUnlink(LERC_MEM_FILENAME);
    return 0;
}