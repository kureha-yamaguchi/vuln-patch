#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>
#include <algorithm>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_vsi.h"
#include "gdal_alg.h"
#include "gdal_frmts.h"

#define LERC_MEM_FILENAME "/vsimem/lerc_sibling_test"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Write fuzzed bytes to an in-memory file, exactly as the reference
    // harness does: raw (data, size), no length prefix, no re-encoding.
    VSILFILE* fp = VSIFileFromMemBuffer(
        LERC_MEM_FILENAME,
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        static_cast<vsi_l_offset>(size),
        FALSE);
    if (fp == nullptr)
        return 0;
    VSIFCloseL(fp);

    GDALAllRegister();
    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hDS = GDALOpen(LERC_MEM_FILENAME, GA_ReadOnly);
    if (hDS == nullptr)
    {
        CPLPopErrorHandler();
        VSIUnlink(LERC_MEM_FILENAME);
        return 0;
    }

    const int nBands = std::min(10, GDALGetRasterCount(hDS));
    const int nXSize = GDALGetRasterXSize(hDS);
    const int nYSize = GDALGetRasterYSize(hDS);

    // Guard against absurd allocations.
    bool bSane = (nXSize > 0 && nYSize > 0 &&
                  (static_cast<GIntBig>(nXSize) * nYSize) < (64 * 1024 * 1024));

    if (bSane)
    {
        for (int i = 0; i < nBands; i++)
        {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, i + 1);
            if (hBand == nullptr)
                continue;

            const int clampX = std::min(1024, nXSize);
            const int clampY = std::min(1024, nYSize);
            if (clampX < 1 || clampY < 1)
                continue;

            // Anchor path: same as reference harness, drives into
            // GDALRasterIO -> IReadBlock -> LERC_Band::Decompress ->
            // Lerc2::Decode -> ReadTiles -> ReadTile.
            GDALChecksumImage(hBand, 0, 0, clampX, clampY);

            // ---- EXPLORE: sibling entry paths into GetLockedBlockRef /
            //      IReadBlock / Decode / ReadTiles / ReadTile, via
            //      call paths the reference harness does not drive. ----

            // (1) Direct RasterIO into Int32 buffer, one-row stripe,
            //     different buffer type than checksum uses.
            {
                std::vector<GInt32> buf(static_cast<size_t>(clampX));
                CPLErr e1 = GDALRasterIO(
                    hBand, GF_Read, 0, 0, clampX, 1,
                    buf.data(), clampX, 1, GDT_Int32, 0, 0);
                (void)e1;
            }

            // (2) Direct RasterIO into Float64 buffer (exercises the
            //     float branch of GDALChecksumImage's sibling callers).
            {
                std::vector<double> buf(static_cast<size_t>(clampX));
                CPLErr e2 = GDALRasterIO(
                    hBand, GF_Read, 0, 0, clampX, 1,
                    buf.data(), clampX, 1, GDT_Float64, 0, 0);
                (void)e2;
            }

            // (3) Full-window read into native-typed buffer, which pulls
            //     complete blocks through GetLockedBlockRef/IReadBlock.
            {
                GDALDataType eDT = GDALGetRasterDataType(hBand);
                int nDTSize = GDALGetDataTypeSizeBytes(eDT);
                if (nDTSize > 0)
                {
                    const int rows = std::min(64, clampY);
                    GIntBig nElems =
                        static_cast<GIntBig>(clampX) * rows;
                    if (nElems > 0 && nElems < (16 * 1024 * 1024))
                    {
                        std::vector<GByte> buf(
                            static_cast<size_t>(nElems) *
                            static_cast<size_t>(nDTSize));
                        CPLErr e3 = GDALRasterIO(
                            hBand, GF_Read, 0, 0, clampX, rows,
                            buf.data(), clampX, rows, eDT, 0, 0);
                        (void)e3;
                    }
                }
            }

            // (4) Route-in through ComputeRasterMinMax, which calls
            //     GetLockedBlockRef -> IReadBlock along a path the
            //     reference checksum harness does not take.
            {
                double adfMinMax[2] = {0.0, 0.0};
                CPLErr e4 = GDALComputeRasterMinMax(hBand, FALSE, adfMinMax);
                (void)e4;
            }
        }
    }

    GDALClose(hDS);
    CPLPopErrorHandler();
    VSIUnlink(LERC_MEM_FILENAME);
    return 0;
}