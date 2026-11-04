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

static void EnsureInit()
{
    static bool inited = false;
    if (!inited)
    {
        CPLSetConfigOption("GDAL_SKIP", "CAD");
        GDALAllRegister();
        CPLPushErrorHandler(CPLQuietErrorHandler);
        inited = true;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    // ---------------------------------------------------------------
    // ANCHOR: exactly reproduce the reference harness byte-to-API map.
    // Write the raw fuzz bytes verbatim to an in-memory file and open
    // it with GDALOpen, then checksum each band. This is the path the
    // recorded PoC was shaped for: it IS the MRF/LERC blob that drives
    // Decompress -> Lerc2::Decode -> ReadTiles -> ReadTile.
    //
    // VSIFileFromMemBuffer with FALSE borrows the buffer: 'data' stays
    // alive for the whole call, so no ownership problem, and no copy.
    // ---------------------------------------------------------------
    const char *pszMemName = "/vsimem/test";
    VSILFILE *fp = VSIFileFromMemBuffer(
        pszMemName,
        reinterpret_cast<GByte *>(const_cast<uint8_t *>(data)),
        static_cast<vsi_l_offset>(size), FALSE);
    VSIFCloseL(fp);

    GDALDatasetH hDS = GDALOpen(pszMemName, GA_ReadOnly);
    if (hDS)
    {
        const int nBands = std::min(10, GDALGetRasterCount(hDS));
        bool bDoCheckSum = true;
        if (nBands > 0)
        {
            int nBlockXSize = 0, nBlockYSize = 0;
            GDALGetBlockSize(GDALGetRasterBand(hDS, 1), &nBlockXSize,
                             &nBlockYSize);
            if (nBlockYSize == 0 ||
                nBlockXSize > 10 * 1024 * 1024 / nBlockYSize)
                bDoCheckSum = false;
        }
        if (bDoCheckSum)
        {
            for (int i = 0; i < nBands; i++)
            {
                GDALRasterBandH hBand = GDALGetRasterBand(hDS, i + 1);
                GDALChecksumImage(hBand, 0, 0,
                                  std::min(1024, GDALGetRasterXSize(hDS)),
                                  std::min(1024, GDALGetRasterYSize(hDS)));
            }
        }

        // -----------------------------------------------------------
        // NEW ROUTE (H9): wrap the just-opened source dataset in a
        // VRT warped dataset and drive it through GDALChecksumImage,
        // which reaches VRTWarpedDataset::ProcessBlock ->
        // WarpRegionToBuffer -> source IReadBlock -> LERC decode,
        // i.e. the same decode-into-fixed-buffer path through a
        // different public entry point (the VRT/warp machinery) that
        // the LERC-local guard does not cover.
        //
        // Only attempt if the source opened cleanly and has a sane
        // small geometry, so the warp setup is cheap.
        // -----------------------------------------------------------
        const int nSrcXSize = GDALGetRasterXSize(hDS);
        const int nSrcYSize = GDALGetRasterYSize(hDS);
        if (nBands >= 1 && nSrcXSize > 0 && nSrcYSize > 0 &&
            nSrcXSize <= 4096 && nSrcYSize <= 4096)
        {
            // Build an auto-warped VRT directly from the open dataset.
            // GDALAutoCreateWarpedVRT returns a dataset owning its own
            // reference on the source; it does not take our bytes.
            GDALDatasetH hWarpDS = GDALAutoCreateWarpedVRT(
                hDS, NULL, NULL, GRA_NearestNeighbour, 0.0, NULL);
            if (hWarpDS)
            {
                const int nWBands = std::min(10, GDALGetRasterCount(hWarpDS));
                bool bWCheck = true;
                if (nWBands > 0)
                {
                    int nBX = 0, nBY = 0;
                    GDALGetBlockSize(GDALGetRasterBand(hWarpDS, 1), &nBX, &nBY);
                    if (nBY == 0 || nBX > 10 * 1024 * 1024 / nBY)
                        bWCheck = false;
                }
                if (bWCheck)
                {
                    for (int i = 0; i < nWBands; i++)
                    {
                        GDALRasterBandH hWBand =
                            GDALGetRasterBand(hWarpDS, i + 1);
                        // This drives VRTWarpedDataset::ProcessBlock ->
                        // WarpRegionToBuffer -> source LERC decode.
                        GDALChecksumImage(
                            hWBand, 0, 0,
                            std::min(1024, GDALGetRasterXSize(hWarpDS)),
                            std::min(1024, GDALGetRasterYSize(hWarpDS)));
                    }
                }
                GDALClose(hWarpDS);
            }
        }

        GDALClose(hDS);
    }

    VSIUnlink(pszMemName);
    return 0;
}