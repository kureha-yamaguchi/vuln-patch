#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_error.h"
#include "cpl_vsi.h"

static void EnsureInit()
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
    EnsureInit();

    const char *pszFilename = "/vsimem/grib_h2_test";

    // Feed the fuzz bytes to the GRIB driver EXACTLY as-is (same mapping as the
    // reference harness: raw (data,size) -> in-memory file -> GDALOpen).
    // The recorded PoC therefore reaches GRIBDataset::Open ->
    // GRIBRasterBand::ReadGribData -> ReadGrib2Record -> g2_getfld ->
    // g2_unpack7 -> {simunpack,comunpack,pngunpack} -> gbits unchanged.
    VSILFILE *fp = VSIFileFromMemBuffer(
        pszFilename,
        reinterpret_cast<GByte *>(const_cast<uint8_t *>(data)),
        static_cast<vsi_l_offset>(size),
        FALSE);
    if (fp == nullptr)
        return 0;
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Primary route: open the GRIB blob. This drives the full unpack chain,
    // including the PNG DRS branch (idrsnum==40/41) -> pngunpack -> gbits
    // when the DRS template section selects it.
    GDALDatasetH hDS = GDALOpen(pszFilename, GA_ReadOnly);

    if (hDS != nullptr)
    {
        // Exploration: force actual band data reads (GRIBRasterBand::LoadData
        // -> ReadGribData), which is the other caller path into the same
        // ReadGrib2Record -> g2_getfld -> g2_unpack7 -> gbits chain for
        // subgrids / later bands.
        int nBands = GDALGetRasterCount(hDS);
        for (int b = 1; b <= nBands && b <= 8; ++b)
        {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, b);
            if (hBand == nullptr)
                continue;

            int nXSize = GDALGetRasterBandXSize(hBand);
            int nYSize = GDALGetRasterBandYSize(hBand);
            if (nXSize <= 0 || nYSize <= 0)
                continue;

            // Read one scanline to trigger LoadData.
            int nReadX = nXSize > 256 ? 256 : nXSize;
            double *pafScan =
                static_cast<double *>(VSIMalloc(sizeof(double) *
                                                static_cast<size_t>(nReadX)));
            if (pafScan != nullptr)
            {
                GDALRasterIO(hBand, GF_Read, 0, 0, nReadX, 1,
                             pafScan, nReadX, 1, GDT_Float64, 0, 0);
                VSIFree(pafScan);
            }
        }

        GDALClose(hDS);
    }

    CPLPopErrorHandler();

    VSIUnlink(pszFilename);

    return 0;
}