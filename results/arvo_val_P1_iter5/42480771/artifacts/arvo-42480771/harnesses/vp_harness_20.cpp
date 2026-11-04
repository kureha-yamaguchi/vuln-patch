#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_error.h"
#include "cpl_vsi.h"

#ifndef GRIB_MEM_FILENAME
#define GRIB_MEM_FILENAME "/vsimem/grib_test"
#endif

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

static void EnsureInit()
{
    static bool bInit = false;
    if (!bInit)
    {
        GDALAllRegister();
        bInit = true;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    // ---------------------------------------------------------------
    // ANCHOR: feed the fuzz bytes to GDALOpen exactly as a GRIB file,
    // the same byte-to-API mapping that makes the recorded PoC valid.
    // This drives GRIBDataset::Open -> ReadGribData -> ReadGrib2Record
    // -> g2_getfld -> g2_unpack7 -> {simunpack,comunpack,pngunpack} -> gbits.
    // ---------------------------------------------------------------
    VSILFILE *fp = VSIFileFromMemBuffer(
        GRIB_MEM_FILENAME,
        reinterpret_cast<GByte *>(const_cast<uint8_t *>(data)),
        static_cast<vsi_l_offset>(size), FALSE);
    if (fp != nullptr)
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hDS = GDALOpen(GRIB_MEM_FILENAME, GA_ReadOnly);
    if (hDS != nullptr)
    {
        // Explore: force reads of the band data (LoadData/RasterIO path),
        // which re-drives ReadGrib2Record -> ... -> gbits for the grid.
        int nBands = GDALGetRasterCount(hDS);
        for (int b = 1; b <= nBands && b <= 4; ++b)
        {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, b);
            if (hBand == nullptr)
                continue;

            int nXSize = GDALGetRasterBandXSize(hBand);
            int nYSize = GDALGetRasterBandYSize(hBand);

            // Read one scanline to trigger LoadData() decoding.
            if (nXSize > 0 && nXSize < 1000000 && nYSize > 0)
            {
                size_t nBuf = static_cast<size_t>(nXSize) * sizeof(double);
                void *pBuf = VSIMalloc(nBuf);
                if (pBuf != nullptr)
                {
                    GDALRasterIO(hBand, GF_Read, 0, 0, nXSize, 1,
                                 pBuf, nXSize, 1, GDT_Float64, 0, 0);
                    VSIFree(pBuf);
                }
            }
        }
        GDALClose(hDS);
    }

    CPLPopErrorHandler();

    VSIUnlink(GRIB_MEM_FILENAME);
    return 0;
}