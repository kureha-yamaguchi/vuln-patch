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

#define MEM_FILENAME "/vsimem/h4_test"

static void EnsureInit()
{
    static bool inited = false;
    if (!inited) {
        GDALAllRegister();
        inited = true;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    // Keep the reference harness's byte-to-API mapping exactly:
    // the WHOLE input becomes the in-memory file, no prefix consumed,
    // no re-encoding. The PoC seeds a LERC/MRF-style blob.
    VSILFILE* fp = VSIFileFromMemBuffer(
        MEM_FILENAME,
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        size, FALSE);
    if (fp == nullptr)
        return 0;
    VSIFCloseL(fp);

    // MRF/LERC is what we want to drive; let GDAL identify it.
    CPLSetConfigOption("GDAL_SKIP", "CAD");

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hDS = nullptr;
    try {
        hDS = GDALOpen(MEM_FILENAME, GA_ReadOnly);
    } catch (...) {
        CPLPopErrorHandler();
        VSIUnlink(MEM_FILENAME);
        return 0;
    }

    if (hDS == nullptr) {
        CPLPopErrorHandler();
        VSIUnlink(MEM_FILENAME);
        return 0;
    }

    try {
        const int nBands = std::min(10, GDALGetRasterCount(hDS));

        // Guard against gigantic blocks so we stay fast on the fixed build.
        bool bOK = true;
        if (nBands > 0) {
            int nBlockXSize = 0, nBlockYSize = 0;
            GDALGetBlockSize(GDALGetRasterBand(hDS, 1),
                             &nBlockXSize, &nBlockYSize);
            if (nBlockYSize <= 0 ||
                nBlockXSize > 10 * 1024 * 1024 / nBlockYSize)
                bOK = false;
        }

        const int nXSize = std::min(1024, GDALGetRasterXSize(hDS));
        const int nYSize = std::min(1024, GDALGetRasterYSize(hDS));

        if (bOK && nBands > 0 && nXSize > 0 && nYSize > 0) {
            for (int i = 0; i < nBands; i++) {
                GDALRasterBandH hBand = GDALGetRasterBand(hDS, i + 1);
                if (hBand == nullptr)
                    continue;

                // ---- NEW ROUTE INTO THE REGION ----
                // GDALGetRasterHistogram -> GDALRasterBand::GetHistogram
                // -> GetLockedBlockRef -> IReadBlock -> LERC_Band::Decompress
                // -> Lerc2::Decode -> ReadTiles / ReadDataOneSweep.
                // This is a public entry point no accepted harness calls, and
                // it drives the SAME LERC2 blob (one-sweep flag path included)
                // through the block-fetch machinery before any checksum call.
                {
                    // Small bucket count keeps work bounded while still
                    // forcing a full read of every block.
                    const int nBuckets = 256;
                    GUIntBig anHistogram[256];
                    memset(anHistogram, 0, sizeof(anHistogram));

                    // dfMin/dfMax span a Byte-ish range; approxOK=0 and
                    // includeOutOfRange=1 force actual pixel reads.
                    GDALGetRasterHistogram(
                        hBand,
                        -0.5,      /* dfMin */
                        255.5,     /* dfMax */
                        nBuckets,
                        anHistogram,
                        TRUE,      /* bIncludeOutOfRange */
                        FALSE,     /* bApproxOK -> real block reads */
                        GDALDummyProgress,
                        nullptr);
                }

                // ---- ANCHOR: reproduce the recorded PoC's route ----
                // Same checksum call the reference harness makes, so the
                // seed PoC still reaches ReadTile/ReadTiles via the exact
                // path it was shaped for.
                GDALChecksumImage(hBand, 0, 0, nXSize, nYSize);
            }
        }
    } catch (...) {
        try { GDALClose(hDS); } catch (...) {}
        CPLPopErrorHandler();
        VSIUnlink(MEM_FILENAME);
        return 0;
    }

    try { GDALClose(hDS); } catch (...) {}
    CPLPopErrorHandler();
    VSIUnlink(MEM_FILENAME);
    return 0;
}