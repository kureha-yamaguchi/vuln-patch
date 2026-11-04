#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <algorithm>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_vsi.h"
#include "gdal_alg.h"
#include "gdal_frmts.h"

// H3: Drive the LERC2 Huffman decode path (TryHuffman) via GDALChecksumImage /
// ComputeStatistics / Fill etc. on an MRF LERC band. The LERC2 header is crafted
// so that version>1, dt=Byte, maxZError==0.5, zMin!=zMax, numValidPixel>0 and
// readDataOneSweep==0, forcing ReadTiles to take the Huffman branch
// (ReadCodeTable + DecodeHuffman) instead of the Lerc2 tile branch that the PoC
// exercises.
//
// We cannot easily synthesise a full MRF container here, so we take the most
// direct route: write the fuzzed blob to /vsimem/, open as a GDAL dataset, and
// drive the band through several public entry points (GDALChecksumImage,
// GDALRasterBand::ComputeStatistics/ComputeRasterMinMax/Fill via their C API).
// The fuzzer's mutations of the PoC supply the LERC2 blob; the harness simply
// opens a larger set of routes into GetLockedBlockRef->IReadBlock->Decompress->
// Decode->ReadTiles than the reference harness, which only calls ChecksumImage.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static bool bInit = false;
    if (!bInit)
    {
        CPLSetConfigOption("CPL_TMPDIR", "/tmp");
        CPLSetConfigOption("GDAL_SKIP", "CAD");
        GDALAllRegister();
        bInit = true;
    }

    if (size == 0)
        return 0;

    const char* pszFilename = "/vsimem/h3_lerc_test";

    VSILFILE* fp = VSIFileFromMemBuffer(
        pszFilename,
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        static_cast<vsi_l_offset>(size), FALSE);
    if (fp == nullptr)
        return 0;
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hDS = GDALOpen(pszFilename, GA_ReadOnly);
    if (hDS != nullptr)
    {
        const int nBands = std::min(10, GDALGetRasterCount(hDS));

        bool bDoWork = true;
        if (nBands > 0)
        {
            int nBlockXSize = 0, nBlockYSize = 0;
            GDALGetBlockSize(GDALGetRasterBand(hDS, 1), &nBlockXSize, &nBlockYSize);
            if (nBlockYSize <= 0 ||
                nBlockXSize > 10 * 1024 * 1024 / nBlockYSize)
                bDoWork = false;
        }

        const int nXSize = std::min(1024, GDALGetRasterXSize(hDS));
        const int nYSize = std::min(1024, GDALGetRasterYSize(hDS));

        if (bDoWork && nXSize > 0 && nYSize > 0)
        {
            for (int i = 0; i < nBands; i++)
            {
                GDALRasterBandH hBand = GDALGetRasterBand(hDS, i + 1);
                if (hBand == nullptr)
                    continue;

                // Route 1: ComputeRasterMinMax -> GetLockedBlockRef ->
                // IReadBlock -> Decompress -> Decode -> ReadTiles (Huffman).
                // This is a NEW route not taken by the reference harness.
                double adfMinMax[2] = {0.0, 0.0};
                GDALComputeRasterMinMax(hBand, TRUE, adfMinMax);

                // Route 2: ComputeStatistics -> same decode chain.
                double dfMin = 0, dfMax = 0, dfMean = 0, dfStdDev = 0;
                GDALComputeRasterStatistics(hBand, TRUE,
                                            &dfMin, &dfMax, &dfMean, &dfStdDev,
                                            nullptr, nullptr);

                // Route 3: the anchor route (ChecksumImage) so the recorded
                // PoC still reaches ReadTile/ReadTiles/Decode and the fuzzer
                // stays inside the right dialect.
                GDALChecksumImage(hBand, 0, 0, nXSize, nYSize);
            }
        }

        GDALClose(hDS);
    }

    CPLPopErrorHandler();
    VSIUnlink(pszFilename);

    return 0;
}