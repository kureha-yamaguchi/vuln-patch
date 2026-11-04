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

#define MEM_FILENAME "/vsimem/lerc_h5_test"

static void EnsureInit()
{
    static bool inited = false;
    if (!inited)
    {
        // Prefer the MRF/LERC driver path; skip CAD like the reference harness.
        CPLSetConfigOption("GDAL_SKIP", "CAD");
        GDALAllRegister();
        inited = true;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    // Feed the PoC bytes to the API EXACTLY as the reference harness does:
    // raw in-memory buffer -> GDALOpen. No prefix consumed, no re-encoding.
    // This keeps the recorded PoC a valid crashing seed: the MRF raw-LERC
    // open path derives nRows/nCols/dt from the Lerc2 header inside these
    // bytes, and IReadBlock allocates tinfo.size+3 from the same blob.
    VSILFILE *fp = VSIFileFromMemBuffer(
        MEM_FILENAME,
        reinterpret_cast<GByte *>(const_cast<uint8_t *>(data)),
        static_cast<vsi_l_offset>(size),
        FALSE);
    if (fp)
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hDS = GDALOpen(MEM_FILENAME, GA_ReadOnly);
    if (hDS)
    {
        const int nBands = std::min(10, GDALGetRasterCount(hDS));

        // Only attempt decode if the block geometry is sane, to keep the
        // harness fast and avoid huge allocations.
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

            for (int i = 0; i < nBands && nXSize > 0 && nYSize > 0; i++)
            {
                GDALRasterBandH hBand = GDALGetRasterBand(hDS, i + 1);
                if (!hBand)
                    continue;

                // NEW ROUTE #1: GDALGetRasterHistogram ->
                //   GDALRasterBand::GetHistogram -> GetLockedBlockRef ->
                //   IReadBlock -> LERC_Band::Decompress -> Lerc2::Decode ->
                //   Lerc2::ReadMask.  This reaches the same decode chain as
                //   the PoC but through a band entry point the existing
                //   harnesses do not use for this chain, so on the fixed
                //   build the fuzzer explores ReadMask from here.
                {
                    const int nBuckets = 256;
                    GUIntBig *panHisto = static_cast<GUIntBig *>(
                        VSIMalloc(sizeof(GUIntBig) * nBuckets));
                    if (panHisto)
                    {
                        memset(panHisto, 0, sizeof(GUIntBig) * nBuckets);
                        // bIncludeOutOfRange=1, bApproxOK=0 forces an exact
                        // pass over every pixel, i.e. a full IReadBlock
                        // decode of the Lerc2 tile and its mask.
                        GDALGetRasterHistogramEx(hBand,
                                                 -0.5, 255.5,
                                                 nBuckets, panHisto,
                                                 TRUE, FALSE,
                                                 GDALDummyProgress, nullptr);
                        VSIFree(panHisto);
                    }
                }

                // NEW ROUTE #2: GDALComputeRasterMinMax ->
                //   GDALRasterBand::ComputeRasterMinMax -> GetLockedBlockRef
                //   -> IReadBlock -> ... -> Lerc2::ReadMask.  A second,
                //   distinct public entry into the exact same decode chain;
                //   different inner loop, same unbounded-cursor root cause.
                {
                    double adfMinMax[2] = {0.0, 0.0};
                    GDALComputeRasterMinMax(hBand, FALSE, adfMinMax);
                }

                // Only probe band 1 heavily; break to keep execs/sec high.
                break;
            }
        }

        GDALClose(hDS);
    }

    CPLPopErrorHandler();

    VSIUnlink(MEM_FILENAME);
    return 0;
}