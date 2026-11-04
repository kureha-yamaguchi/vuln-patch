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
    static bool bInit = false;
    if (!bInit)
    {
        bInit = true;
        CPLSetConfigOption("CPL_TMPDIR", "/tmp");
        GDALAllRegister();
    }
}

#define MEM_FILENAME "/vsimem/gribtest"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    // Keep the reference harness byte-to-API mapping: write the whole input
    // verbatim to an in-memory file and let the driver parse it.  The PoC is a
    // complete GRIB2 message, so it flows straight through
    //   GDALOpenEx -> GRIBDataset::Open -> ReadGribData -> ReadGrib2Record
    //   -> g2_getfld -> g2_unpack7 -> {simunpack,comunpack,pngunpack} -> gbits
    VSILFILE *fp = VSIFileFromMemBuffer(
        MEM_FILENAME,
        reinterpret_cast<GByte *>(const_cast<uint8_t *>(data)),
        static_cast<vsi_l_offset>(size), FALSE);
    if (fp)
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Anchor: open exactly like the reference path would, which drives the
    // GRIB Section-5 DRS dispatch in g2_unpack7.  For PNG-packed (idrsnum
    // 40/41) the fuzzer's mutations of the PoC's Section 5 template number and
    // Section 3 grid dimensions steer execution onto pngunpack while keeping
    // the same outer container the PoC established.
    const char *const apszDrivers[] = { "GRIB", nullptr };
    GDALDatasetH hDS = GDALOpenEx(
        MEM_FILENAME, GDAL_OF_RASTER | GDAL_OF_VERBOSE_ERROR,
        apszDrivers, nullptr, nullptr);

    if (hDS)
    {
        // Explore: force reads of each band's data, which drives
        // GRIBRasterBand::LoadData -> ReadGribData -> ... -> gbits via the
        // RasterIO path (sibling H7), distinct from Open's first-band probe.
        int nBands = GDALGetRasterCount(hDS);
        for (int i = 1; i <= nBands && i <= 8; i++)
        {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, i);
            if (!hBand)
                continue;
            int nXSize = GDALGetRasterBandXSize(hBand);
            int nYSize = GDALGetRasterBandYSize(hBand);
            if (nXSize <= 0 || nYSize <= 0)
                continue;
            // Read a single pixel to trigger decompression of this band.
            double dfVal = 0.0;
            GDALRasterIO(hBand, GF_Read, 0, 0, 1, 1, &dfVal, 1, 1,
                         GDT_Float64, 0, 0);
        }
        GDALClose(hDS);
    }

    CPLPopErrorHandler();

    VSIUnlink(MEM_FILENAME);
    return 0;
}