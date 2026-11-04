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

static void ensure_init()
{
    static bool inited = false;
    if (!inited)
    {
        GDALAllRegister();
        inited = true;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    ensure_init();

    // Keep the reference harness's byte-to-API mapping EXACTLY:
    // raw (data,size) bytes become the file content, opened via GDALOpen.
    const char *pszFilename = "/vsimem/gdal_lerc_h5";

    VSILFILE *fp = VSIFileFromMemBuffer(
        pszFilename,
        reinterpret_cast<GByte *>(const_cast<uint8_t *>(data)),
        static_cast<vsi_l_offset>(size),
        FALSE);
    if (fp == nullptr)
        return 0;
    VSIFCloseL(fp);

    CPLSetConfigOption("GDAL_SKIP", "CAD");
    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hDS = nullptr;
    try
    {
        hDS = GDALOpen(pszFilename, GA_ReadOnly);
    }
    catch (...)
    {
        CPLPopErrorHandler();
        VSIUnlink(pszFilename);
        return 0;
    }

    if (hDS == nullptr)
    {
        CPLPopErrorHandler();
        VSIUnlink(pszFilename);
        return 0;
    }

    try
    {
        const int nTotalBands = GDALGetRasterCount(hDS);
        const int nBands = std::min(10, nTotalBands);

        // Guard against runaway work on huge declared dimensions.
        const int nXSize = GDALGetRasterXSize(hDS);
        const int nYSize = GDALGetRasterYSize(hDS);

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

        if (bDoWork && nBands > 0)
        {
            for (int i = 0; i < nBands; i++)
            {
                GDALRasterBandH hBand = GDALGetRasterBand(hDS, i + 1);
                if (hBand == nullptr)
                    continue;

                // ---- NEW ROUTE #1: GDALGetRasterHistogram (int panHistogram
                // variant) -> GDALRasterBand::GetHistogram -> GetLockedBlockRef
                // -> IReadBlock -> LERC_Band::Decompress -> Lerc2::Decode
                // -> ReadHeader / ReadTiles / ReadTile.
                // This public entry point is NOT exercised by prior harnesses
                // (they use the "Ex" variant). It drives the same fuzzed bytes
                // through the same decode region via a different caller of
                // GetLockedBlockRef, exercising the unbounded tile/header read.
                {
                    int anHistogram[256];
                    memset(anHistogram, 0, sizeof(anHistogram));
                    try
                    {
                        GDALGetRasterHistogram(
                            hBand,
                            -0.5, 255.5,
                            256,
                            anHistogram,
                            /* bIncludeOutOfRange = */ FALSE,
                            /* bApproxOK = */ FALSE,
                            /* pfnProgress = */ nullptr,
                            /* pProgressData = */ nullptr);
                    }
                    catch (...)
                    {
                        // Library may throw; swallow so exploration continues.
                    }
                }

                // ---- NEW ROUTE #2: direct block-shaped GDALRasterIO read.
                // This routes through GDALRasterBand::RasterIO ->
                // IRasterIO -> GetLockedBlockRef -> IReadBlock -> Decompress,
                // reaching the Lerc2 header/tile decode along a path distinct
                // from GDALChecksumImage's line-by-line reads (it issues a
                // single full-block-width read, exercising the packed-buffer
                // fast path in IRasterIO).
                if (nXSize > 0 && nYSize > 0)
                {
                    const int nReadX = std::min(256, nXSize);
                    const int nReadY = std::min(256, nYSize);
                    const GDALDataType eDT = GDALGetRasterDataType(hBand);
                    const int nDTSize = GDALGetDataTypeSizeBytes(eDT);
                    if (nDTSize > 0 &&
                        (GIntBig)nReadX * nReadY * nDTSize <
                            (GIntBig)16 * 1024 * 1024)
                    {
                        void *pBuf = VSIMalloc(
                            (size_t)nReadX * nReadY * nDTSize);
                        if (pBuf != nullptr)
                        {
                            try
                            {
                                GDALRasterIO(
                                    hBand, GF_Read,
                                    0, 0, nReadX, nReadY,
                                    pBuf, nReadX, nReadY,
                                    eDT, 0, 0);
                            }
                            catch (...)
                            {
                            }
                            VSIFree(pBuf);
                        }
                    }
                }
            }

            // ---- ANCHOR: the reference harness's exact call. On the
            // vulnerable build the PoC crashes here (or inside the new
            // routes above, which reach the same region first); on the
            // fixed build, control reaches this point and the fuzzer keeps
            // exploring the new routes.
            for (int i = 0; i < nBands; i++)
            {
                GDALRasterBandH hBand = GDALGetRasterBand(hDS, i + 1);
                if (hBand == nullptr)
                    continue;
                try
                {
                    GDALChecksumImage(
                        hBand, 0, 0,
                        std::min(1024, GDALGetRasterXSize(hDS)),
                        std::min(1024, GDALGetRasterYSize(hDS)));
                }
                catch (...)
                {
                }
            }
        }
    }
    catch (...)
    {
        GDALClose(hDS);
        CPLPopErrorHandler();
        VSIUnlink(pszFilename);
        return 0;
    }

    GDALClose(hDS);
    CPLPopErrorHandler();
    VSIUnlink(pszFilename);
    return 0;
}