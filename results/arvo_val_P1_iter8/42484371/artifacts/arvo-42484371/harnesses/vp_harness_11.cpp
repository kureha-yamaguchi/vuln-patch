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

// H7 route: drive the MRF/LERC IReadBlock path through GDALRasterIO with a
// non-packed buffer window (and an idempotence oracle on overlapping reads),
// a route the generic GDALChecksumImage harness does not take.

static void EnsureInit()
{
    static bool done = false;
    if (!done)
    {
        GDALAllRegister();
        done = true;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    // The whole blob is the MRF/LERC container, same mapping as the reference
    // harness (bytes -> in-memory file -> GDALOpen). The PoC seeds this file.
    const char *pszFilename = "/vsimem/h7_test";

    VSILFILE *fp = VSIFileFromMemBuffer(
        pszFilename,
        reinterpret_cast<GByte *>(const_cast<uint8_t *>(data)),
        static_cast<vsi_l_offset>(size), FALSE);
    if (fp == nullptr)
        return 0;
    VSIFCloseL(fp);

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
        const int nBands = GDALGetRasterCount(hDS);
        const int nXSize = GDALGetRasterXSize(hDS);
        const int nYSize = GDALGetRasterYSize(hDS);

        if (nBands >= 1 && nXSize > 0 && nYSize > 0 &&
            nXSize <= 4096 && nYSize <= 4096)
        {
            // Limit total work so the fuzzer stays fast.
            const int nUseBands = nBands < 4 ? nBands : 4;

            for (int iBand = 1; iBand <= nUseBands; iBand++)
            {
                GDALRasterBandH hBand = GDALGetRasterBand(hDS, iBand);
                if (hBand == nullptr)
                    continue;

                int nBlockXSize = 0, nBlockYSize = 0;
                GDALGetBlockSize(hBand, &nBlockXSize, &nBlockYSize);
                if (nBlockXSize <= 0 || nBlockYSize <= 0)
                    continue;

                // Skip pathological huge blocks.
                if (nBlockXSize > 10 * 1024 * 1024 / nBlockYSize)
                    continue;

                const GDALDataType eDT = GDALGetRasterDataType(hBand);
                const int nDTSize = GDALGetDataTypeSizeBytes(eDT);
                if (nDTSize <= 0)
                    continue;

                // Carve a read window from the fuzz bytes so libFuzzer can
                // steer which tile(s) IReadBlock is forced to decode and with
                // what (non-packed) buffer geometry.
                int selX = 0, selY = 0;
                unsigned char modeByte = 0;
                if (size >= 4)
                {
                    selX = (int)(data[0] ^ data[2]);
                    selY = (int)(data[1] ^ data[3]);
                    modeByte = data[size - 1];
                }

                // Clamp read window into a single tile-sized region, offset by
                // the carved selectors (modulo tile grid).
                int nBlocksPerRow = (nXSize + nBlockXSize - 1) / nBlockXSize;
                int nBlocksPerCol = (nYSize + nBlockYSize - 1) / nBlockYSize;
                if (nBlocksPerRow <= 0 || nBlocksPerCol <= 0)
                    continue;

                int bx = selX % nBlocksPerRow;
                int by = selY % nBlocksPerCol;

                int nXOff = bx * nBlockXSize;
                int nYOff = by * nBlockYSize;
                if (nXOff >= nXSize || nYOff >= nYSize)
                    continue;

                int nWinX = nBlockXSize;
                int nWinY = nBlockYSize;
                if (nXOff + nWinX > nXSize)
                    nWinX = nXSize - nXOff;
                if (nYOff + nWinY > nYSize)
                    nWinY = nYSize - nYOff;
                if (nWinX < 1 || nWinY < 1)
                    continue;

                // Guard total bytes.
                const long long nPixels = (long long)nWinX * nWinY;
                if (nPixels > 4 * 1024 * 1024)
                    continue;

                const size_t nBufBytes = (size_t)nPixels * (size_t)nDTSize;

                // ---- Route A: non-packed read (line spacing padded) ----
                // This drives GDALRasterBand::IRasterIO down a block-fetch path
                // with nLineSpace != nPixelSpace*nXSize, which the packed
                // fast-path in the checksum harness never takes.
                const GSpacing nPixelSpace = nDTSize;
                const GSpacing nLineSpace = nPixelSpace * (nWinX + 1); // padded
                const size_t nPaddedBytes = (size_t)nWinY * (size_t)nLineSpace;

                void *pBufA = VSIMalloc(nPaddedBytes ? nPaddedBytes : 1);
                if (pBufA == nullptr)
                    continue;
                memset(pBufA, 0, nPaddedBytes ? nPaddedBytes : 1);

                CPLErr eErrA = CE_Failure;
                try
                {
                    eErrA = GDALRasterIO(hBand, GF_Read,
                                         nXOff, nYOff, nWinX, nWinY,
                                         pBufA, nWinX, nWinY, eDT,
                                         (int)nPixelSpace, (int)nLineSpace);
                }
                catch (...)
                {
                    VSIFree(pBufA);
                    throw;
                }

                // ---- Route B: packed read of the SAME window ----
                void *pBufB = VSIMalloc(nBufBytes ? nBufBytes : 1);
                if (pBufB == nullptr)
                {
                    VSIFree(pBufA);
                    continue;
                }
                memset(pBufB, 0, nBufBytes ? nBufBytes : 1);

                CPLErr eErrB = CE_Failure;
                try
                {
                    eErrB = GDALRasterIO(hBand, GF_Read,
                                         nXOff, nYOff, nWinX, nWinY,
                                         pBufB, nWinX, nWinY, eDT,
                                         0, 0);
                }
                catch (...)
                {
                    VSIFree(pBufA);
                    VSIFree(pBufB);
                    throw;
                }

                // Metamorphic oracle: two equivalent reads of the same window
                // (packed vs padded line spacing) must yield identical pixel
                // values for any correct implementation. A disagreement that
                // is not merely an I/O failure signals the decode writing the
                // wrong bytes (e.g. a partially-decoded tile left stale in one
                // layout but not the other).
                if (eErrA == CE_None && eErrB == CE_None &&
                    (modeByte & 1) == 0)
                {
                    const unsigned char *pA = (const unsigned char *)pBufA;
                    const unsigned char *pB = (const unsigned char *)pBufB;
                    bool bMismatch = false;
                    for (int row = 0; row < nWinY && !bMismatch; row++)
                    {
                        const unsigned char *rowA =
                            pA + (size_t)row * (size_t)nLineSpace;
                        const unsigned char *rowB =
                            pB + (size_t)row * (size_t)nWinX * (size_t)nDTSize;
                        if (memcmp(rowA, rowB,
                                   (size_t)nWinX * (size_t)nDTSize) != 0)
                        {
                            bMismatch = true;
                        }
                    }
                    if (bMismatch)
                    {
                        fprintf(stderr,
                                "[oracle:packed_vs_padded] identical window "
                                "read produced different pixels (band %d, "
                                "off %d,%d size %dx%d)\n",
                                iBand, nXOff, nYOff, nWinX, nWinY);
                        VSIFree(pBufA);
                        VSIFree(pBufB);
                        GDALClose(hDS);
                        CPLPopErrorHandler();
                        VSIUnlink(pszFilename);
                        std::abort();
                    }
                }

                VSIFree(pBufA);
                VSIFree(pBufB);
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