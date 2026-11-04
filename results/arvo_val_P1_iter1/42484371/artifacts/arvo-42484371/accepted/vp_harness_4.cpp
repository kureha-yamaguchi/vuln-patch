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

static const size_t kMaxPixels = 2 * 1024 * 1024;

static void ExploreBand(GDALRasterBandH hBand, int nX, int nY)
{
    // Route-in: approximate min/max (GetLockedBlockRef via ComputeRasterMinMax)
    double adfMinMax[2] = {0, 0};
    GDALComputeRasterMinMax(hBand, TRUE, adfMinMax);

    // Route-in: histogram
    GUIntBig anHist[64];
    memset(anHist, 0, sizeof(anHist));
    GDALGetRasterHistogramEx(hBand, -0.5, 255.5, 64, anHist, FALSE, TRUE,
                             NULL, NULL);

    // Direct block read
    int nBX = 0, nBY = 0;
    GDALGetBlockSize(hBand, &nBX, &nBY);
    if (nBX > 0 && nBY > 0 &&
        static_cast<size_t>(nBX) * nBY <= kMaxPixels)
    {
        int nDTSize = GDALGetDataTypeSizeBytes(GDALGetRasterDataType(hBand));
        if (nDTSize > 0)
        {
            std::vector<GByte> blk(static_cast<size_t>(nBX) * nBY * nDTSize);
            GDALReadBlock(hBand, 0, 0, &blk[0]);
        }
    }

    // Mask band path (GDALNoDataMaskBand / all-valid mask)
    GDALRasterBandH hMask = GDALGetMaskBand(hBand);
    if (hMask && static_cast<size_t>(nX) * nY <= kMaxPixels)
    {
        std::vector<GByte> m(static_cast<size_t>(nX) * nY);
        GDALRasterIO(hMask, GF_Read, 0, 0, nX, nY, &m[0], nX, nY, GDT_Byte, 0, 0);
    }

    if (static_cast<size_t>(nX) * nY > kMaxPixels)
        return;

    // Metamorphic: full read twice must be identical; subwindow must match.
    std::vector<double> a(static_cast<size_t>(nX) * nY);
    std::vector<double> b(static_cast<size_t>(nX) * nY);
    CPLErrorReset();
    CPLErr e1 = GDALRasterIO(hBand, GF_Read, 0, 0, nX, nY, &a[0], nX, nY,
                             GDT_Float64, 0, 0);
    CPLErr e2 = GDALRasterIO(hBand, GF_Read, 0, 0, nX, nY, &b[0], nX, nY,
                             GDT_Float64, 0, 0);
    if (e1 == CE_None && e2 == CE_None)
    {
        if (memcmp(&a[0], &b[0], a.size() * sizeof(double)) != 0)
        {
            fprintf(stderr, "[oracle:reread] two full reads of the same band differ\n");
            std::abort();
        }
        int x0 = nX / 3, y0 = nY / 3;
        int w = nX - x0, h = nY - y0;
        if (w > 0 && h > 0)
        {
            std::vector<double> s(static_cast<size_t>(w) * h);
            if (GDALRasterIO(hBand, GF_Read, x0, y0, w, h, &s[0], w, h,
                             GDT_Float64, 0, 0) == CE_None)
            {
                for (int j = 0; j < h; j++)
                    if (memcmp(&s[static_cast<size_t>(j) * w],
                               &a[static_cast<size_t>(j + y0) * nX + x0],
                               w * sizeof(double)) != 0)
                    {
                        fprintf(stderr, "[oracle:subwindow] subwindow read disagrees with full read at row %d\n", j);
                        std::abort();
                    }
            }
        }
    }

    // Downsampled read (different IRasterIO branch)
    int bx = std::max(1, nX / 2), by = std::max(1, nY / 2);
    std::vector<int> d(static_cast<size_t>(bx) * by);
    GDALRasterIO(hBand, GF_Read, 0, 0, nX, nY, &d[0], bx, by, GDT_Int32, 0, 0);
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
        const int nX = GDALGetRasterXSize(hDS);
        const int nY = GDALGetRasterYSize(hDS);
        bool bDoCheckSum = true;
        if (nBands > 0)
        {
            int nBlockXSize = 0, nBlockYSize = 0;
            GDALGetBlockSize(GDALGetRasterBand(hDS, 1), &nBlockXSize,
                             &nBlockYSize);
            if (nBlockYSize <= 0 ||
                nBlockXSize > 10 * 1024 * 1024 / nBlockYSize)
                bDoCheckSum = false;
        }
        if (bDoCheckSum && nX > 0 && nY > 0)
        {
            // EXPLORE first
            for (int i = 0; i < nBands; i++)
                ExploreBand(GDALGetRasterBand(hDS, i + 1), nX, nY);

            // Copy to MEM, compare checksums, and exercise Fill on the copy.
            if (static_cast<size_t>(nX) * nY * std::max(1, nBands) <= kMaxPixels)
            {
                GDALDriverH hMem = GDALGetDriverByName("MEM");
                if (hMem)
                {
                    CPLErrorReset();
                    GDALDatasetH hCopy = GDALCreateCopy(hMem, "", hDS, FALSE,
                                                        NULL, NULL, NULL);
                    if (hCopy && CPLGetLastErrorType() == CE_None)
                    {
                        for (int i = 0; i < nBands; i++)
                        {
                            GDALRasterBandH hS = GDALGetRasterBand(hDS, i + 1);
                            GDALRasterBandH hC = GDALGetRasterBand(hCopy, i + 1);
                            if (!hC) continue;
                            CPLErrorReset();
                            int c1 = GDALChecksumImage(hS, 0, 0,
                                        std::min(1024, nX), std::min(1024, nY));
                            bool ok1 = CPLGetLastErrorType() == CE_None;
                            CPLErrorReset();
                            int c2 = GDALChecksumImage(hC, 0, 0,
                                        std::min(1024, nX), std::min(1024, nY));
                            bool ok2 = CPLGetLastErrorType() == CE_None;
                            if (ok1 && ok2 && c1 != c2)
                            {
                                fprintf(stderr, "[oracle:memcopy] checksum source %d != MEM copy %d (band %d)\n",
                                        c1, c2, i + 1);
                                std::abort();
                            }
                            GDALFillRaster(hC, 0.0, 0.0);
                        }
                    }
                    if (hCopy)
                        GDALClose(hCopy);
                }
            }

            // ANCHOR: same as reference harness
            for (int i = 0; i < nBands; i++)
            {
                GDALRasterBandH hBand = GDALGetRasterBand(hDS, i + 1);
                GDALChecksumImage(hBand, 0, 0,
                                  std::min(1024, nX), std::min(1024, nY));
            }
        }
        GDALClose(hDS);
    }
    CPLPopErrorHandler();
    VSIUnlink(MEM_FILENAME);
    return 0;
}