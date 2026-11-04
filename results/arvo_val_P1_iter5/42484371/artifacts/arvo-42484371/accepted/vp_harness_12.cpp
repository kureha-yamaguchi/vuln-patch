#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include <unistd.h>
#include <algorithm>
#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_vsi.h"
#include "gdal_alg.h"
#include "gdal_frmts.h"

// H6 harness: drive the Lerc2 v2 Huffman path into the region through a
// DIFFERENT public entry point than GDALChecksumImage / GDALRasterIO.
//
// We open the raw-LERC blob with GDALOpen, then instead of (or in addition to)
// a plain checksum, we drive IReadBlock -> LERC_Band::Decompress -> Lerc2::Decode
// -> ReadTiles (Huffman branch) through GDALRasterBand::GetHistogram and
// GDALRasterBand::Fill style public entry points that no accepted harness calls.
//
// The byte-to-API mapping for the PoC is preserved: (data,size) is handed to
// the in-memory file verbatim, GDALOpen reads it, and the tile decode walks it.

static const char *kMemName = "/vsimem/lerc2_h6_blob";

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static bool initialized = false;
    if (!initialized) {
        CPLSetConfigOption("GDAL_SKIP", "CAD");
        GDALAllRegister();
        initialized = true;
    }

    if (size == 0)
        return 0;

    // Feed the fuzz bytes to the in-memory file exactly as the reference
    // harness does: no length prefix, no re-encoding, FALSE = do not take
    // ownership of the buffer.
    VSILFILE *fp = VSIFileFromMemBuffer(
        kMemName,
        reinterpret_cast<GByte *>(const_cast<uint8_t *>(data)),
        static_cast<vsi_l_offset>(size), FALSE);
    if (fp == nullptr)
        return 0;
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hDS = GDALOpen(kMemName, GA_ReadOnly);
    if (hDS != nullptr) {
        const int nBands = std::min(10, GDALGetRasterCount(hDS));
        for (int i = 0; i < nBands; i++) {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, i + 1);
            if (hBand == nullptr)
                continue;

            // Guard against pathologically large block sizes (same spirit
            // as the reference harness's checksum guard).
            int nBlockXSize = 0, nBlockYSize = 0;
            GDALGetBlockSize(hBand, &nBlockXSize, &nBlockYSize);
            if (nBlockYSize <= 0 ||
                nBlockXSize > 10 * 1024 * 1024 / nBlockYSize)
                continue;

            // Route 1: GDALGetRasterHistogram-style path reaches
            // GDALRasterBand::GetHistogram -> GetLockedBlockRef -> IReadBlock
            // -> LERC_Band::Decompress -> Lerc2::Decode -> ReadTiles (Huffman).
            // This is a public entry point not used by the anchored checksum
            // route; it still walks the same under-fuzzed tile decoder.
            {
                const int nBuckets = 256;
                GUIntBig *panHistogram = static_cast<GUIntBig *>(
                    VSIMalloc(sizeof(GUIntBig) * nBuckets));
                if (panHistogram != nullptr) {
                    memset(panHistogram, 0, sizeof(GUIntBig) * nBuckets);
                    // Non-approximate so it actually reads the raster data,
                    // forcing IReadBlock and the Lerc2 tile decode to run.
                    GDALGetRasterHistogramEx(hBand,
                                             -0.5, 255.5,
                                             nBuckets, panHistogram,
                                             /*bIncludeOutOfRange*/ TRUE,
                                             /*bApproxOK*/ FALSE,
                                             GDALDummyProgress, nullptr);
                    VSIFree(panHistogram);
                }
            }

            // Route 2: ComputeStatistics public entry point (non-approx),
            // another distinct caller of GetLockedBlockRef -> IReadBlock that
            // drives the same tile decode region.
            {
                double dfMin = 0, dfMax = 0, dfMean = 0, dfStdDev = 0;
                GDALComputeRasterStatistics(hBand,
                                            /*bApproxOK*/ FALSE,
                                            &dfMin, &dfMax, &dfMean, &dfStdDev,
                                            GDALDummyProgress, nullptr);
            }
        }

        GDALClose(hDS);
    }

    CPLPopErrorHandler();
    VSIUnlink(kMemName);
    return 0;
}