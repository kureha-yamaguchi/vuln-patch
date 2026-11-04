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

#define MEM_FILENAME "/vsimem/test_h9"

static void EnsureInit()
{
    static bool bDone = false;
    if (!bDone)
    {
        GDALAllRegister();
        CPLSetConfigOption("GDAL_SKIP", "CAD");
        CPLPushErrorHandler(CPLQuietErrorHandler);
        bDone = true;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    // Reference-harness byte->API mapping: the whole (data,size) IS the file.
    // Keep it verbatim so the recorded PoC still drives the MRF/LERC2 path.
    VSILFILE* fp = VSIFileFromMemBuffer(MEM_FILENAME,
            reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
            size, FALSE);
    if (fp == nullptr)
        return 0;
    VSIFCloseL(fp);

    GDALDatasetH hDS = nullptr;
    try {
        hDS = GDALOpen(MEM_FILENAME, GA_ReadOnly);
    } catch (...) {
        VSIUnlink(MEM_FILENAME);
        return 0;
    }

    if (hDS == nullptr)
    {
        VSIUnlink(MEM_FILENAME);
        return 0;
    }

    try {
        const int nTotalBands = GDALGetRasterCount(hDS);
        const int nBands = std::min(10, nTotalBands);
        const int nXSize = GDALGetRasterXSize(hDS);
        const int nYSize = GDALGetRasterYSize(hDS);

        if (nBands > 0 && nXSize > 0 && nYSize > 0)
        {
            // Guard against absurd block geometry to keep per-input work small,
            // same spirit as the reference harness bDoCheckSum guard.
            int nBlockXSize = 0, nBlockYSize = 0;
            GDALGetBlockSize(GDALGetRasterBand(hDS, 1),
                             &nBlockXSize, &nBlockYSize);

            bool bOK = true;
            if (nBlockYSize <= 0 ||
                nBlockXSize > 10 * 1024 * 1024 / nBlockYSize)
                bOK = false;

            const int nRXSize = std::min(1024, nXSize);
            const int nRYSize = std::min(1024, nYSize);

            if (bOK && nRXSize > 0 && nRYSize > 0)
            {
                // NEW ROUTE (H9): drive the SAME parsed LERC2 state through
                // the dataset-level, multi-band RasterIO path
                // (GDALDatasetRasterIO -> GDALDataset::BlockBasedRasterIO ->
                //  GetLockedBlockRef -> IReadBlock -> LERC_Band::Decompress ->
                //  Lerc2::Decode -> ReadTiles -> ReadTile), instead of
                // per-band GDALChecksumImage. This reaches the faulting
                // Lerc2::ReadTile frame via a different outer caller.
                GDALDataType eDT = GDALGetRasterDataType(GDALGetRasterBand(hDS, 1));
                int nDTSize = GDALGetDataTypeSizeBytes(eDT);
                if (nDTSize <= 0)
                    nDTSize = 1;

                // Band map over all selected bands (1-based).
                int* panBandMap = static_cast<int*>(
                    VSIMalloc(static_cast<size_t>(nBands) * sizeof(int)));
                if (panBandMap != nullptr)
                {
                    for (int i = 0; i < nBands; i++)
                        panBandMap[i] = i + 1;

                    // Packed multi-band interleaved buffer.
                    size_t nPixels = static_cast<size_t>(nRXSize) *
                                     static_cast<size_t>(nRYSize) *
                                     static_cast<size_t>(nBands);
                    size_t nBufBytes = nPixels * static_cast<size_t>(nDTSize);

                    // Cap to avoid huge allocations; if too big skip this route.
                    if (nBufBytes > 0 && nBufBytes <= 64u * 1024u * 1024u)
                    {
                        void* pBuf = VSIMalloc(nBufBytes);
                        if (pBuf != nullptr)
                        {
                            GDALDatasetRasterIO(hDS, GF_Read,
                                                0, 0, nRXSize, nRYSize,
                                                pBuf, nRXSize, nRYSize,
                                                eDT, nBands, panBandMap,
                                                0, 0, 0);
                            VSIFree(pBuf);
                        }
                    }
                    VSIFree(panBandMap);
                }

                // Anchor: still exercise the original per-band checksum route
                // so the recorded PoC continues to hit the known site too.
                for (int i = 0; i < nBands; i++)
                {
                    GDALRasterBandH hBand = GDALGetRasterBand(hDS, i + 1);
                    if (hBand == nullptr)
                        continue;
                    GDALChecksumImage(hBand, 0, 0, nRXSize, nRYSize);
                }
            }
        }
    } catch (...) {
        GDALClose(hDS);
        VSIUnlink(MEM_FILENAME);
        return 0;
    }

    GDALClose(hDS);
    VSIUnlink(MEM_FILENAME);
    return 0;
}