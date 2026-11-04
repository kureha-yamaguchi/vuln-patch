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

#define MEM_FILENAME "/vsimem/test"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Initialise the library once.
    static bool initialized = false;
    if (!initialized) {
        CPLSetConfigOption("GDAL_SKIP", "CAD");
        GDALAllRegister();
        initialized = true;
    }

    // Keep the reference harness's byte-to-API mapping EXACTLY:
    // write (data, size) verbatim into an in-memory file and GDALOpen it.
    VSILFILE* fp = VSIFileFromMemBuffer(
        MEM_FILENAME,
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        size, FALSE);
    if (fp)
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hDS = GDALOpen(MEM_FILENAME, GA_ReadOnly);
    if (hDS) {
        const int nBands = std::min(10, GDALGetRasterCount(hDS));
        bool bDoCheckSum = true;
        if (nBands > 0) {
            int nBlockXSize = 0, nBlockYSize = 0;
            GDALGetBlockSize(GDALGetRasterBand(hDS, 1), &nBlockXSize,
                             &nBlockYSize);
            if (nBlockYSize != 0 &&
                nBlockXSize > 10 * 1024 * 1024 / nBlockYSize)
                bDoCheckSum = false;
        }

        const int nXSize = std::min(1024, GDALGetRasterXSize(hDS));
        const int nYSize = std::min(1024, GDALGetRasterYSize(hDS));

        for (int i = 0; i < nBands; i++) {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, i + 1);
            if (hBand == nullptr)
                continue;

            // --- ANCHOR: the reference-harness path that reaches ReadTile
            // through the block cache (GDALChecksumImage -> GDALRasterIO ->
            // RasterIO -> IRasterIO -> GetLockedBlockRef -> IReadBlock ->
            // Decompress -> Lerc2::Decode -> ReadTiles -> ReadTile).
            if (bDoCheckSum) {
                GDALChecksumImage(hBand, 0, 0, nXSize, nYSize);
            }

            // --- NEW ROUTE 1: GetHistogram, an alternate caller of
            // GetLockedBlockRef that no accepted harness drives.  This
            // re-enters the LERC decode region via a different outer path,
            // so on the fixed build the fuzzer can explore from here.
            {
                GUIntBig anHistogram[256];
                memset(anHistogram, 0, sizeof(anHistogram));
                GDALGetRasterHistogramEx(hBand, -0.5, 255.5, 256,
                                         anHistogram,
                                         FALSE /*bIncludeOutOfRange*/,
                                         FALSE /*bApproxOK*/,
                                         nullptr, nullptr);
            }

            // --- NEW ROUTE 2: GetMaskBand + checksum.  The mask band's
            // IRasterIO (GDALNoDataMaskBand / GDALRescaledAlphaBand) is a
            // distinct IRasterIO that fans back into the same block fetch
            // machinery (GetLockedBlockRef -> IReadBlock -> Decompress),
            // not exercised by any accepted harness.
            {
                GDALRasterBandH hMask = GDALGetMaskBand(hBand);
                if (hMask != nullptr) {
                    GDALChecksumImage(hMask, 0, 0, nXSize, nYSize);
                }
            }

            // --- NEW ROUTE 3: GDALComputeBandStats, another distinct
            // consumer of GetLockedBlockRef -> IReadBlock -> LERC decode.
            {
                double dfMean = 0.0, dfStdDev = 0.0;
                GDALComputeBandStats(hBand, 1, &dfMean, &dfStdDev,
                                     nullptr, nullptr);
            }
        }

        GDALClose(hDS);
    }

    CPLPopErrorHandler();
    VSIUnlink(MEM_FILENAME);
    return 0;
}