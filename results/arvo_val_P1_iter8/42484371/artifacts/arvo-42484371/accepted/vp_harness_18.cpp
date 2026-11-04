#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include <unistd.h>

#include <algorithm>
#include <vector>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_vsi.h"
#include "gdal_alg.h"
#include "gdal_frmts.h"

#define MEM_FILENAME "/vsimem/test_h9"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static bool bInit = false;
    if (!bInit)
    {
        CPLSetConfigOption("GDAL_SKIP", "CAD");
        GDALAllRegister();
        bInit = true;
    }

    // Keep the reference harness's byte-to-API mapping EXACTLY:
    // hand the raw (data,size) blob to GDAL via an in-memory file, open it,
    // then let MRF/LERC2 parse the bytes. The PoC "Lerc2 Cnt..." magic flows
    // through unchanged.
    VSILFILE *fp = VSIFileFromMemBuffer(
        MEM_FILENAME,
        reinterpret_cast<GByte *>(const_cast<uint8_t *>(data)),
        static_cast<vsi_l_offset>(size), FALSE);
    if (fp == nullptr)
        return 0;
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hDS = nullptr;
    try {
        hDS = GDALOpen(MEM_FILENAME, GA_ReadOnly);
    } catch (...) {
        CPLPopErrorHandler();
        VSIUnlink(MEM_FILENAME);
        return 0;
    }

    if (hDS == nullptr)
    {
        CPLPopErrorHandler();
        VSIUnlink(MEM_FILENAME);
        return 0;
    }

    try {
        const int nRasterCount = GDALGetRasterCount(hDS);
        const int nXSize = GDALGetRasterXSize(hDS);
        const int nYSize = GDALGetRasterYSize(hDS);

        if (nRasterCount > 0 && nXSize > 0 && nYSize > 0)
        {
            // Guard against absurd block sizes so we stay fast.
            int nBlockXSize = 0, nBlockYSize = 0;
            GDALGetBlockSize(GDALGetRasterBand(hDS, 1),
                             &nBlockXSize, &nBlockYSize);

            bool bReasonable = true;
            if (nBlockYSize <= 0 ||
                nBlockXSize > 10 * 1024 * 1024 / nBlockYSize)
                bReasonable = false;

            // Clamp the read window so we don't allocate huge buffers, but do
            // NOT clamp the LERC2 header fields the fuzzer controls -- the
            // tile-decode overflow happens inside Decompress regardless of the
            // outer window size, as long as at least one block is fetched.
            const int nReadX = std::min(256, nXSize);
            const int nReadY = std::min(256, nYSize);

            if (bReasonable && nReadX > 0 && nReadY > 0)
            {
                // NEW ROUTE (H9): multi-band dataset-level RasterIO.
                // When several bands share a common block size/type, GDAL takes
                // the GDALDataset::BlockBasedRasterIO() path, which drives
                // GetLockedBlockRef -> IReadBlock -> LERC_Band::Decompress ->
                // Lerc2::Decode -> ReadTiles -> ReadTile through a DIFFERENT
                // outer caller than GDALChecksumImage / per-band GDALRasterIO.
                const int nBands = std::min(10, nRasterCount);

                std::vector<int> anBandMap(nBands);
                for (int i = 0; i < nBands; i++)
                    anBandMap[i] = i + 1;

                GDALDataType eDT =
                    GDALGetRasterDataType(GDALGetRasterBand(hDS, 1));
                int nDTSize = GDALGetDataTypeSizeBytes(eDT);
                if (nDTSize <= 0)
                    nDTSize = 1;

                // Pixel-interleaved buffer for all requested bands.
                size_t nBufBytes = static_cast<size_t>(nReadX) *
                                   static_cast<size_t>(nReadY) *
                                   static_cast<size_t>(nBands) *
                                   static_cast<size_t>(nDTSize);
                if (nBufBytes > 0 && nBufBytes <= 64 * 1024 * 1024)
                {
                    void *pBuf = VSIMalloc(nBufBytes);
                    if (pBuf != nullptr)
                    {
                        // Multi-band read -> BlockBasedRasterIO (new region fn).
                        GDALDatasetRasterIO(
                            hDS, GF_Read,
                            0, 0, nReadX, nReadY,
                            pBuf, nReadX, nReadY,
                            eDT,
                            nBands, anBandMap.data(),
                            0, 0, 0);
                        VSIFree(pBuf);
                    }
                }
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