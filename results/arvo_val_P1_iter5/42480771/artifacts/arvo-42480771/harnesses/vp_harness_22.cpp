#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_error.h"
#include "cpl_vsi.h"
#include "cpl_string.h"

static void EnsureInit()
{
    static bool inited = false;
    if (!inited)
    {
        GDALAllRegister();
        inited = true;
    }
}

#define MEM_FILENAME "/vsimem/test.grib"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    // Feed the raw fuzz bytes verbatim into an in-memory file, exactly like
    // the reference harness does (no length prefix, no re-encoding).
    VSILFILE *fp = VSIFileFromMemBuffer(
        MEM_FILENAME,
        reinterpret_cast<GByte *>(const_cast<uint8_t *>(data)),
        static_cast<vsi_l_offset>(size), FALSE);
    if (fp != nullptr)
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Primary route: open as a raster dataset. This drives the GRIB driver's
    // GRIBDataset::Open -> ReadGribData -> ReadGrib2Record -> g2_getfld ->
    // g2_unpack7 -> (simunpack/comunpack/pngunpack) -> gbits chain, which is
    // the region under analysis. The PoC triggers the original crash here.
    GDALDatasetH hDS = GDALOpenEx(MEM_FILENAME,
                                  GDAL_OF_RASTER | GDAL_OF_VERBOSE_ERROR,
                                  nullptr, nullptr, nullptr);

    if (hDS != nullptr)
    {
        // Exploration: read band data, driving the LoadData / RasterIO path
        // (GRIBRasterBand::LoadData -> ReadGribData -> ...), a sibling caller
        // of ReadGribData that re-enters the same unpacking chain for later
        // subgrids/bands (H7) and, for PNG/complex DRS templates, pngunpack /
        // comunpack (H1/H2).
        int nBands = GDALGetRasterCount(hDS);
        int nXSize = GDALGetRasterXSize(hDS);
        int nYSize = GDALGetRasterYSize(hDS);

        if (nXSize > 0 && nYSize > 0 && nBands > 0)
        {
            // Keep work small: read a single pixel block worth per band.
            int nReadX = nXSize > 64 ? 64 : nXSize;
            int nReadY = nYSize > 64 ? 64 : nYSize;

            for (int b = 1; b <= nBands && b <= 8; ++b)
            {
                GDALRasterBandH hBand = GDALGetRasterBand(hDS, b);
                if (hBand == nullptr)
                    continue;

                double *buf = static_cast<double *>(
                    VSIMalloc3(sizeof(double), nReadX, nReadY));
                if (buf == nullptr)
                    continue;

                GDALRasterIO(hBand, GF_Read, 0, 0, nReadX, nReadY,
                             buf, nReadX, nReadY, GDT_Float64, 0, 0);
                VSIFree(buf);
            }
        }

        GDALClose(hDS);
    }

    CPLPopErrorHandler();

    VSIUnlink(MEM_FILENAME);

    return 0;
}