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

#define MEM_FILENAME "/vsimem/test_lerc_h5"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static bool bInit = false;
    if (!bInit)
    {
        CPLSetConfigOption("CPL_TMPDIR", "/tmp");
        GDALAllRegister();
        bInit = true;
    }

    // Anchor: feed (data,size) to GDALOpen exactly as the reference harness
    // does -- the recorded PoC is a raw blob that an auto-detecting driver
    // (MRF/LERC) picks up directly. No re-encoding, no length prefix.
    VSILFILE* fp = VSIFileFromMemBuffer(
        MEM_FILENAME,
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        static_cast<vsi_l_offset>(size),
        FALSE);
    if (fp == nullptr)
        return 0;
    VSIFCloseL(fp);

    CPLSetConfigOption("GDAL_SKIP", "CAD");
    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hDS = GDALOpen(MEM_FILENAME, GA_ReadOnly);
    if (hDS != nullptr)
    {
        const int nBands = std::min(10, GDALGetRasterCount(hDS));

        bool bDoWork = true;
        if (nBands > 0)
        {
            int nBlockXSize = 0, nBlockYSize = 0;
            GDALGetBlockSize(GDALGetRasterBand(hDS, 1),
                             &nBlockXSize, &nBlockYSize);
            if (nBlockYSize == 0 ||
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

                // --- NEW ROUTE #1: GDALComputeRasterMinMax ->
                //     GDALRasterBand::ComputeRasterMinMax -> GetLockedBlockRef
                //     -> IReadBlock -> LERC_Band::Decompress -> Lerc2::Decode
                //     -> ReadTiles -> ReadTile.  A different entry into the
                //     same decode-into-fixed-block region than GDALChecksumImage.
                double adfMinMax[2] = { 0.0, 0.0 };
                GDALComputeRasterMinMax(hBand, FALSE, adfMinMax);

                // --- NEW ROUTE #2: GDALGetRasterHistogramEx ->
                //     GDALRasterBand::GetHistogram -> GetLockedBlockRef ->
                //     IReadBlock, yet another public entry into the region.
                GUIntBig anHist[16];
                memset(anHist, 0, sizeof(anHist));
                GDALGetRasterHistogramEx(hBand, -0.5, 255.5, 16, anHist,
                                         FALSE, TRUE, nullptr, nullptr);

                // --- NEW ROUTE #3: GDALComputeRasterStatistics ->
                //     GDALRasterBand::ComputeStatistics -> GetLockedBlockRef.
                double dfMin = 0, dfMax = 0, dfMean = 0, dfStdDev = 0;
                GDALComputeRasterStatistics(hBand, FALSE, &dfMin, &dfMax,
                                            &dfMean, &dfStdDev,
                                            nullptr, nullptr);

                // --- Anchor replay: the original PoC crash site is reached
                //     through GDALChecksumImage -> GDALRasterIO -> IRasterIO
                //     -> GetLockedBlockRef -> IReadBlock -> LERC decode.
                GDALChecksumImage(hBand, 0, 0,
                                  std::min(1024, GDALGetRasterXSize(hDS)),
                                  std::min(1024, GDALGetRasterYSize(hDS)));
            }
        }

        GDALClose(hDS);
    }

    CPLPopErrorHandler();
    VSIUnlink(MEM_FILENAME);
    return 0;
}