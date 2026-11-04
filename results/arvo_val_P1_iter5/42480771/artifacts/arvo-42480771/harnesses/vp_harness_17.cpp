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

    const char *pszMemFile = "/vsimem/grib_h2_test.grb2";

    // Primary path: feed the fuzz bytes UNCHANGED, exactly as the reference
    // harness does (raw buffer -> in-memory file -> open). This keeps the
    // recorded PoC a valid seed and drives ReadGrib2Record -> g2_getfld ->
    // g2_unpack7 -> {simunpack,pngunpack} -> gbits.
    VSILFILE *fp = VSIFileFromMemBuffer(
        pszMemFile,
        reinterpret_cast<GByte *>(const_cast<uint8_t *>(data)),
        static_cast<vsi_l_offset>(size),
        FALSE);
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hDS = GDALOpenEx(pszMemFile, GDAL_OF_RASTER | GDAL_OF_VERBOSE_ERROR,
                                  NULL, NULL, NULL);
    if (hDS != NULL)
    {
        // Explore: force reading of raster band data to drive the
        // GRIBRasterBand::LoadData -> ReadGribData path as well.
        int nBands = GDALGetRasterCount(hDS);
        for (int b = 1; b <= nBands && b <= 4; ++b)
        {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, b);
            if (hBand == NULL)
                continue;
            int nXSize = GDALGetRasterBandXSize(hBand);
            int nYSize = GDALGetRasterBandYSize(hBand);
            if (nXSize <= 0 || nYSize <= 0)
                continue;
            // Clamp a tiny read window to keep per-input work small.
            int nReadX = nXSize > 16 ? 16 : nXSize;
            int nReadY = nYSize > 16 ? 16 : nYSize;
            double buf[16 * 16];
            GDALRasterIO(hBand, GF_Read, 0, 0, nReadX, nReadY,
                         buf, nReadX, nReadY, GDT_Float64, 0, 0);
        }
        GDALClose(hDS);
    }

    CPLPopErrorHandler();

    VSIUnlink(pszMemFile);

    return 0;
}