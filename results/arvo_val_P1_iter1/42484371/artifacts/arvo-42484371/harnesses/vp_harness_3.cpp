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

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#ifndef MEM_FILENAME
#define MEM_FILENAME "/vsimem/test"
#endif

extern "C" int LLVMFuzzerInitialize(int* argc, char*** argv);
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *buf, size_t len);

int LLVMFuzzerInitialize(int* /*argc*/, char*** argv)
{
    const char* exe_path = (*argv)[0];
    CPLSetConfigOption("GDAL_DATA", CPLGetPath(exe_path));
    return 0;
}

static void ExploreBand(GDALRasterBandH hBand, int nXSize, int nYSize)
{
    // Route-ins into GetLockedBlockRef -> IReadBlock -> Lerc2 decode
    float afSamples[64];
    GDALGetRandomRasterSample(hBand, 64, afSamples);
    GDALFlushRasterCache(hBand);

    double adfMinMax[2] = {0, 0};
    GDALComputeRasterMinMax(hBand, TRUE, adfMinMax);
    GDALFlushRasterCache(hBand);

    GUIntBig anHist[256];
    GDALGetRasterHistogramEx(hBand, -0.5, 255.5, 256, anHist, TRUE, TRUE,
                             nullptr, nullptr);
    GDALFlushRasterCache(hBand);

    int nBX = 0, nBY = 0;
    GDALGetBlockSize(hBand, &nBX, &nBY);
    if (nBX <= 0 || nBY <= 0) return;
    const GDALDataType eDT = GDALGetRasterDataType(hBand);
    const int nDTSize = GDALGetDataTypeSizeBytes(eDT);
    if (nDTSize <= 0) return;
    if ((GIntBig)nBX * nBY * nDTSize > 10 * 1024 * 1024) return;
    const size_t nBlockBytes = (size_t)nBX * nBY * nDTSize;

    // Oracle 1: direct IReadBlock is deterministic.
    std::vector<GByte> b1(nBlockBytes, 0), b2(nBlockBytes, 0);
    CPLErr e1 = GDALReadBlock(hBand, 0, 0, b1.data());
    CPLErr e2 = GDALReadBlock(hBand, 0, 0, b2.data());
    if (e1 == CE_None && e2 == CE_None &&
        memcmp(b1.data(), b2.data(), nBlockBytes) != 0)
    {
        fprintf(stderr, "[oracle:readblock-determinism] two reads of block 0,0 differ\n");
        std::abort();
    }

    // Oracle 2: cached RasterIO of the block window equals direct block read.
    const int nW = std::min(nBX, nXSize);
    const int nH = std::min(nBY, nYSize);
    if (e1 == CE_None && nW > 0 && nH > 0)
    {
        GDALFlushRasterCache(hBand);
        std::vector<GByte> win((size_t)nBX * nBY * nDTSize, 0);
        CPLErr e3 = GDALRasterIO(hBand, GF_Read, 0, 0, nW, nH, win.data(),
                                 nW, nH, eDT, nDTSize, nBX * nDTSize);
        if (e3 == CE_None)
        {
            for (int y = 0; y < nH; y++)
            {
                if (memcmp(win.data() + (size_t)y * nBX * nDTSize,
                           b1.data() + (size_t)y * nBX * nDTSize,
                           (size_t)nW * nDTSize) != 0)
                {
                    fprintf(stderr, "[oracle:rasterio-vs-block] row %d differs\n", y);
                    std::abort();
                }
            }
        }
    }
    GDALFlushRasterCache(hBand);

    // Mask band path (NoDataMaskBand / AllValid / per-dataset)
    GDALRasterBandH hMask = GDALGetMaskBand(hBand);
    if (hMask && nW > 0 && nH > 0)
    {
        std::vector<GByte> m((size_t)nW * nH);
        GDALRasterIO(hMask, GF_Read, 0, 0, nW, nH, m.data(), nW, nH,
                     GDT_Byte, 0, 0);
    }
    GDALFlushRasterCache(hBand);
}

int LLVMFuzzerTestOneInput(const uint8_t *buf, size_t len)
{
    VSILFILE* fp = VSIFileFromMemBuffer(MEM_FILENAME,
            reinterpret_cast<GByte*>(const_cast<uint8_t*>(buf)), len, FALSE);
    VSIFCloseL(fp);
    CPLSetConfigOption("GDAL_SKIP", "CAD");
    GDALAllRegister();
    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hDS = GDALOpen(MEM_FILENAME, GA_ReadOnly);
    if (hDS)
    {
        const int nBands = std::min(10, GDALGetRasterCount(hDS));
        const int nXSize = GDALGetRasterXSize(hDS);
        const int nYSize = GDALGetRasterYSize(hDS);
        bool bDoCheckSum = true;
        if (nBands > 0)
        {
            int nBlockXSize = 0, nBlockYSize = 0;
            GDALGetBlockSize(GDALGetRasterBand(hDS, 1), &nBlockXSize, &nBlockYSize);
            if (nBlockYSize <= 0 || nBlockXSize > 10 * 1024 * 1024 / nBlockYSize)
                bDoCheckSum = false;
        }
        if (bDoCheckSum)
        {
            // Explore before anchoring
            for (int i = 0; i < nBands; i++)
                ExploreBand(GDALGetRasterBand(hDS, i + 1), nXSize, nYSize);

            // Anchor: checksum, as in the reference harness
            std::vector<int> sums(nBands, 0);
            CPLErrorReset();
            for (int i = 0; i < nBands; i++)
            {
                GDALRasterBandH hBand = GDALGetRasterBand(hDS, i + 1);
                sums[i] = GDALChecksumImage(hBand, 0, 0,
                                            std::min(1024, nXSize),
                                            std::min(1024, nYSize));
            }
            const bool bOk1 = CPLGetLastErrorType() == CE_None;
            GDALClose(hDS);
            hDS = nullptr;

            // Oracle 3: reopening yields identical checksums.
            if (bOk1)
            {
                GDALDatasetH hDS2 = GDALOpen(MEM_FILENAME, GA_ReadOnly);
                if (hDS2 && GDALGetRasterCount(hDS2) >= nBands)
                {
                    CPLErrorReset();
                    for (int i = 0; i < nBands; i++)
                    {
                        GDALRasterBandH hBand = GDALGetRasterBand(hDS2, i + 1);
                        int s = GDALChecksumImage(hBand, 0, 0,
                                                  std::min(1024, nXSize),
                                                  std::min(1024, nYSize));
                        if (CPLGetLastErrorType() == CE_None && s != sums[i])
                        {
                            fprintf(stderr, "[oracle:checksum-reopen] band %d: %d vs %d\n",
                                    i + 1, sums[i], s);
                            std::abort();
                        }
                    }
                }
                if (hDS2) GDALClose(hDS2);
            }
        }
        if (hDS) GDALClose(hDS);
    }
    CPLPopErrorHandler();
    VSIUnlink(MEM_FILENAME);
    return 0;
}