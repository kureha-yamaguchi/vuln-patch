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

static void EnsureInit()
{
    static bool bInit = false;
    if (!bInit)
    {
        CPLSetConfigOption("GDAL_SKIP", "CAD");
        GDALAllRegister();
        CPLSetConfigOption("CPL_TMPDIR", "/tmp");
        bInit = true;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    // Feed the fuzz bytes to GDAL exactly the way the reference harness does:
    // dump them verbatim into a /vsimem file and open it. This preserves the
    // recorded PoC's byte-to-API mapping (no prefix, no re-encoding), so the
    // PoC still drives GDAL's format probing into the MRF/LERC2 path.
    VSILFILE *fp = VSIFileFromMemBuffer(
        MEM_FILENAME,
        reinterpret_cast<GByte *>(const_cast<uint8_t *>(data)),
        static_cast<vsi_l_offset>(size), FALSE);
    if (fp == nullptr)
        return 0;
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hDS = GDALOpen(MEM_FILENAME, GA_ReadOnly);
    if (hDS != nullptr)
    {
        const int nBands = std::min(10, GDALGetRasterCount(hDS));

        bool bDoCheckSum = true;
        if (nBands > 0)
        {
            int nBlockXSize = 0, nBlockYSize = 0;
            GDALGetBlockSize(GDALGetRasterBand(hDS, 1),
                             &nBlockXSize, &nBlockYSize);
            if (nBlockYSize != 0 &&
                nBlockXSize > 10 * 1024 * 1024 / nBlockYSize)
                bDoCheckSum = false;
        }

        const int nXSize = GDALGetRasterXSize(hDS);
        const int nYSize = GDALGetRasterYSize(hDS);

        if (bDoCheckSum)
        {
            const int nCksX = std::min(1024, nXSize);
            const int nCksY = std::min(1024, nYSize);

            for (int i = 0; i < nBands; i++)
            {
                GDALRasterBandH hBand = GDALGetRasterBand(hDS, i + 1);

                // --- ANCHOR: the exact call the reference harness makes.
                // This is the path that routes the PoC through
                // GDALChecksumImage -> GDALRasterIO -> IRasterIO ->
                // GetLockedBlockRef -> MRF IReadBlock -> LERC_Band::Decompress
                // -> Lerc2::Decode -> ReadTiles -> ReadTile.
                GDALChecksumImage(hBand, 0, 0, nCksX, nCksY);

                // --- EXPLORE: drive the same parsed MRF/LERC2 state through
                // ADDITIONAL decode-into-fixed-buffer entry points that the
                // reference harness never calls. Each of these re-enters
                // IReadBlock / RasterIO on the same band but with different
                // window geometry, forcing the per-tile bit-stuffed decode
                // (comprFlag==1) path in Lerc2::ReadTile to run against
                // differently-sized destination buffers -- the H2 variant
                // where bufferVec size and tile pixel count can disagree.

                // (a) Sub-window checksums: partial tiles at edges exercise
                //     tileW/tileH != microBlockSize, changing the
                //     (i1-i0)*(j1-j0) count that ReadTile compares against
                //     bufferVec.size().
                if (nXSize > 1 && nYSize > 1)
                {
                    GDALChecksumImage(hBand, 0, 0,
                                      std::max(1, nCksX / 2),
                                      std::max(1, nCksY / 2));
                    GDALChecksumImage(hBand,
                                      nXSize / 2, nYSize / 2,
                                      std::max(1, std::min(nCksX, nXSize - nXSize / 2)),
                                      std::max(1, std::min(nCksY, nYSize - nYSize / 2)));
                }

                // (b) Statistics / min-max also call GetLockedBlockRef ->
                //     IReadBlock -> Decompress, a sibling route into the same
                //     tile decode that does not go through GDALChecksumImage.
                double adfMinMax[2];
                GDALComputeRasterMinMax(hBand, FALSE, adfMinMax);

                double dfMin = 0, dfMax = 0, dfMean = 0, dfStd = 0;
                GDALComputeRasterStatistics(hBand, FALSE,
                                            &dfMin, &dfMax, &dfMean, &dfStd,
                                            nullptr, nullptr);

                // (c) A direct raw RasterIO read into an undersized/oddly
                //     shaped destination buffer, another public caller of the
                //     block-decode chain, varying the requested geometry so
                //     the fuzzer can push nReqXSize/nReqYSize into the
                //     mismatched-count region.
                if (nCksX > 0 && nCksY > 0)
                {
                    const int rX = std::min(nCksX, 256);
                    const int rY = std::min(nCksY, 256);
                    size_t nBytes = static_cast<size_t>(rX) *
                                    static_cast<size_t>(rY) * 4;
                    void *pBuf = VSIMalloc(nBytes);
                    if (pBuf != nullptr)
                    {
                        GDALRasterIO(hBand, GF_Read,
                                     0, 0, rX, rY,
                                     pBuf, rX, rY,
                                     GDT_Int32, 0, 0);
                        VSIFree(pBuf);
                    }
                }
            }
        }

        GDALClose(hDS);
    }

    CPLPopErrorHandler();

    VSIUnlink(MEM_FILENAME);
    return 0;
}