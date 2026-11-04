#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_vsi.h"
#include "gdal_alg.h"
#include "gdal_frmts.h"

// This harness drives LERC2-in-MRF decode through two routes the existing
// set does not exercise:
//   (1) GDALDatasetRasterIO over all bands (multi-band packed read ->
//       GDALDataset::BlockBasedRasterIO -> GetLockedBlockRef -> IReadBlock ->
//       LERC_Band::Decompress -> Lerc2::Decode -> ReadTiles -> ReadTile)
//   (2) GDALRasterBand::GetHistogram (not-yet-exercised entry point that also
//       funnels into GetLockedBlockRef -> IReadBlock -> ...).
//
// The fuzzer owns the raw bytes (the LERC blob / MRF container); we pass
// (data,size) to the in-memory file exactly like the reference harness so the
// recorded PoC stays valid as a seed.

static void EnsureInit()
{
    static bool done = false;
    if (!done)
    {
        CPLSetConfigOption("GDAL_SKIP", "CAD");
        GDALAllRegister();
        CPLPushErrorHandler(CPLQuietErrorHandler);
        done = true;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    if (size == 0)
        return 0;

    // Mirror the reference harness's byte->API mapping: the raw bytes become
    // the contents of an in-memory file that GDALOpen will probe.  No length
    // prefix, no re-encoding.
    const char *pszFilename = "/vsimem/lerc_mrf_h9";

    VSILFILE *fp = VSIFileFromMemBuffer(
        pszFilename,
        reinterpret_cast<GByte *>(const_cast<uint8_t *>(data)),
        static_cast<vsi_l_offset>(size),
        FALSE);
    if (fp == nullptr)
        return 0;
    VSIFCloseL(fp);

    GDALDatasetH hDS = nullptr;
    try
    {
        hDS = GDALOpen(pszFilename, GA_ReadOnly);
    }
    catch (...)
    {
        VSIUnlink(pszFilename);
        return 0;
    }

    if (hDS == nullptr)
    {
        VSIUnlink(pszFilename);
        return 0;
    }

    try
    {
        const int nRasterCount = GDALGetRasterCount(hDS);
        const int nXSize = GDALGetRasterXSize(hDS);
        const int nYSize = GDALGetRasterYSize(hDS);

        // Guard against absurd dimensions so per-input work stays small and
        // we do not OOM on the fixed build.
        if (nRasterCount > 0 && nRasterCount <= 16 &&
            nXSize > 0 && nYSize > 0 &&
            nXSize <= 4096 && nYSize <= 4096 &&
            static_cast<GIntBig>(nXSize) * nYSize <= 1024 * 1024)
        {
            // Avoid pathological block sizes (same guard the reference uses).
            int nBlockXSize = 0, nBlockYSize = 0;
            GDALGetBlockSize(GDALGetRasterBand(hDS, 1),
                             &nBlockXSize, &nBlockYSize);

            bool bOk = (nBlockYSize > 0) &&
                       (nBlockXSize <= 10 * 1024 * 1024 / nBlockYSize);

            if (bOk)
            {
                const int nReadX = (nXSize < 256) ? nXSize : 256;
                const int nReadY = (nYSize < 256) ? nYSize : 256;

                // --- ROUTE 1: multi-band packed dataset RasterIO ----------
                // This drives GDALDataset::BlockBasedRasterIO (H9), a caller
                // of GetLockedBlockRef/IReadBlock that the per-band checksum
                // route never enters.  Build a band map for all bands and do a
                // single packed read, forcing the "common block / packed"
                // fast path.
                const GDALDataType eDT =
                    GDALGetRasterDataType(GDALGetRasterBand(hDS, 1));
                int nDTSize = GDALGetDataTypeSizeBytes(eDT);
                if (nDTSize <= 0)
                    nDTSize = 1;

                // Clamp allocation.
                const GIntBig nPixels =
                    static_cast<GIntBig>(nReadX) * nReadY * nRasterCount;
                if (nPixels > 0 &&
                    nPixels <= static_cast<GIntBig>(16) * 1024 * 1024)
                {
                    const size_t nBufSize =
                        static_cast<size_t>(nPixels) *
                        static_cast<size_t>(nDTSize);

                    void *pBuf = VSIMalloc(nBufSize);
                    if (pBuf != nullptr)
                    {
                        int *panBandMap = static_cast<int *>(
                            VSIMalloc(sizeof(int) * nRasterCount));
                        if (panBandMap != nullptr)
                        {
                            for (int i = 0; i < nRasterCount; i++)
                                panBandMap[i] = i + 1;

                            // Band-interleaved packed read -> BlockBasedRasterIO
                            GDALDatasetRasterIO(
                                hDS, GF_Read,
                                0, 0, nReadX, nReadY,
                                pBuf, nReadX, nReadY,
                                eDT,
                                nRasterCount, panBandMap,
                                0, 0, 0);

                            VSIFree(panBandMap);
                        }
                        VSIFree(pBuf);
                    }
                }

                // --- ROUTE 2: GetHistogram (not-yet-exercised entry) ------
                // GDALRasterBand::GetHistogram also funnels through
                // GetLockedBlockRef -> IReadBlock -> Decompress -> ReadTile,
                // via a different outer caller than RasterIO/Checksum.
                GDALRasterBandH hBand1 = GDALGetRasterBand(hDS, 1);
                if (hBand1 != nullptr)
                {
                    const int nBuckets = 256;
                    GUIntBig *panHist = static_cast<GUIntBig *>(
                        VSIMalloc(sizeof(GUIntBig) * nBuckets));
                    if (panHist != nullptr)
                    {
                        memset(panHist, 0, sizeof(GUIntBig) * nBuckets);
                        GDALGetRasterHistogramEx(
                            hBand1,
                            -0.5, 255.5,
                            nBuckets, panHist,
                            FALSE,   // bIncludeOutOfRange
                            FALSE,   // bApproxOK -> exact, forces full read
                            nullptr, nullptr);
                        VSIFree(panHist);
                    }
                }
            }
        }
    }
    catch (...)
    {
        try { GDALClose(hDS); } catch (...) {}
        VSIUnlink(pszFilename);
        return 0;
    }

    try { GDALClose(hDS); } catch (...) {}
    VSIUnlink(pszFilename);
    return 0;
}