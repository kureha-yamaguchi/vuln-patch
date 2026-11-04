#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_error.h"
#include "cpl_vsi.h"

#define MEM_FILENAME "/vsimem/test.grib2"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static bool bInit = false;
    if (!bInit)
    {
        GDALAllRegister();
        bInit = true;
    }

    // Write the fuzz bytes verbatim to an in-memory file, exactly the way the
    // reference harness hands (buf, len) to the API: no length prefix, no
    // re-encoding, no byte-by-byte translation.
    VSILFILE *fp = VSIFileFromMemBuffer(
        MEM_FILENAME,
        reinterpret_cast<GByte *>(const_cast<uint8_t *>(data)),
        static_cast<vsi_l_offset>(size), FALSE);
    if (fp == nullptr)
        return 0;
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Primary anchor route: GDALOpenEx -> GRIBDataset::Open ->
    // ReadGribData -> ReadGrib2Record -> unpk_grib2 -> unpk_g2ncep ->
    // g2_getfld -> g2_unpack7 -> {simunpack,comunpack,pngunpack} -> gbits.
    GDALDatasetH hDS = GDALOpenEx(MEM_FILENAME, GDAL_OF_RASTER | GDAL_OF_READONLY,
                                  nullptr, nullptr, nullptr);

    if (hDS != nullptr)
    {
        // Explore: drive band RasterIO (the LoadData path, sibling H7) so the
        // same ndpts/nbits assumption is re-exercised through band reads.
        int nBands = GDALGetRasterCount(hDS);
        for (int i = 1; i <= nBands && i <= 8; i++)
        {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, i);
            if (hBand == nullptr)
                continue;
            int nXSize = GDALGetRasterBandXSize(hBand);
            int nYSize = GDALGetRasterBandYSize(hBand);
            if (nXSize <= 0 || nYSize <= 0)
                continue;
            // Read a single scanline to trigger block loading.
            if (nXSize > 4096) nXSize = 4096;
            double *buf = static_cast<double *>(
                VSIMalloc(static_cast<size_t>(nXSize) * sizeof(double)));
            if (buf != nullptr)
            {
                GDALRasterIO(hBand, GF_Read, 0, 0, nXSize, 1, buf,
                             nXSize, 1, GDT_Float64, 0, 0);
                VSIFree(buf);
            }
        }
        GDALClose(hDS);
    }

    CPLPopErrorHandler();

    VSIUnlink(MEM_FILENAME);
    return 0;
}