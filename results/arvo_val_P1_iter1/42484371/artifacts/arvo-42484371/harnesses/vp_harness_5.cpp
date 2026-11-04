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

#define MEM_FILENAME "/vsimem/test"

extern "C" int LLVMFuzzerInitialize(int* argc, char*** argv);
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *buf, size_t len);

int LLVMFuzzerInitialize(int* /*argc*/, char*** argv)
{
    const char* exe_path = (*argv)[0];
    CPLSetConfigOption("GDAL_DATA", CPLGetPath(exe_path));
    return 0;
}

static bool ReadWindow(GDALRasterBandH hBand, int nX, int nY,
                       std::vector<double>& out)
{
    out.assign(static_cast<size_t>(nX) * nY, 0.0);
    return GDALRasterIO(hBand, GF_Read, 0, 0, nX, nY, out.data(), nX, nY,
                        GDT_Float64, 0, 0) == CE_None;
}

static void ExploreBand(GDALRasterBandH hBand, int nX, int nY)
{
    // 1) Full-window read, flush cache, re-read: decoding must be deterministic.
    std::vector<double> a, b;
    bool okA = ReadWindow(hBand, nX, nY, a);
    GDALFlushRasterCache(hBand);
    bool okB = ReadWindow(hBand, nX, nY, b);
    if (okA && okB && a.size() == b.size() &&
        memcmp(a.data(), b.data(), a.size() * sizeof(double)) != 0)
    {
        fprintf(stderr, "[oracle:lerc2-nondeterministic] two decodes of the "
                        "same tile produced different pixels\n");
        std::abort();
    }

    // 2) Different buffer type / subsampled window -> different IRasterIO paths.
    {
        int bx = std::max(1, nX / 2), by = std::max(1, nY / 2);
        std::vector<GByte> small(static_cast<size_t>(bx) * by);
        GDALFlushRasterCache(hBand);
        GDALRasterIO(hBand, GF_Read, 0, 0, nX, nY, small.data(), bx, by,
                     GDT_Byte, 0, 0);
    }
    {
        // Single row reads at the bottom edge (partial tiles).
        std::vector<GInt32> row(nX);
        GDALFlushRasterCache(hBand);
        GDALRasterIO(hBand, GF_Read, 0, nY - 1, nX, 1, row.data(), nX, 1,
                     GDT_Int32, 0, 0);
    }

    // 3) Histogram route into GetLockedBlockRef.
    {
        GUIntBig hist[256];
        memset(hist, 0, sizeof(hist));
        GDALFlushRasterCache(hBand);
        GDALGetRasterHistogramEx(hBand, -0.5, 255.5, 256, hist, TRUE, FALSE,
                                 GDALDummyProgress, nullptr);
    }

    // 4) Min/max and statistics.
    {
        double mm[2] = {0, 0};
        GDALFlushRasterCache(hBand);
        GDALComputeRasterMinMax(hBand, FALSE, mm);
    }

    // 5) Mask band route (GDALNoDataMaskBand / all-valid mask).
    {
        GDALRasterBandH hMask = GDALGetMaskBand(hBand);
        if (hMask)
        {
            std::vector<GByte> m(static_cast<size_t>(nX) * nY);
            GDALFlushRasterCache(hBand);
            GDALRasterIO(hMask, GF_Read, 0, 0, nX, nY, m.data(), nX, nY,
                         GDT_Byte, 0, 0);
        }
    }

    // 6) Random sample route.
    {
        float samples[64];
        GDALFlushRasterCache(hBand);
        GDALGetRandomRasterSample(hBand, 64, samples);
    }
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
        const int nX = std::min(1024, GDALGetRasterXSize(hDS));
        const int nY = std::min(1024, GDALGetRasterYSize(hDS));
        if (bDoCheckSum && nX > 0 && nY > 0)
        {
            // Explore first through sibling entry points.
            for (int i = 0; i < nBands; i++)
            {
                GDALRasterBandH hBand = GDALGetRasterBand(hDS, i + 1);
                ExploreBand(hBand, nX, nY);
            }
            // Anchor: the reference harness' call.
            for (int i = 0; i < nBands; i++)
            {
                GDALRasterBandH hBand = GDALGetRasterBand(hDS, i + 1);
                GDALFlushRasterCache(hBand);
                GDALChecksumImage(hBand, 0, 0, nX, nY);
            }
        }
        GDALClose(hDS);
    }
    CPLPopErrorHandler();
    VSIUnlink(MEM_FILENAME);
    return 0;
}