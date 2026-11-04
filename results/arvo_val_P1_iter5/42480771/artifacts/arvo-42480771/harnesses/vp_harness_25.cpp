#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_error.h"
#include "cpl_vsi.h"

#define MEM_FILENAME "/vsimem/test.grb"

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

    // Write the fuzz bytes VERBATIM to an in-memory file, exactly as the
    // reference harness does (no length prefix, no re-encoding, no consumed
    // prefix). This is what makes the recorded PoC a valid seed.
    VSILFILE *fp = VSIFileFromMemBuffer(
        MEM_FILENAME,
        reinterpret_cast<GByte *>(const_cast<uint8_t *>(data)),
        static_cast<vsi_l_offset>(size), FALSE);
    if (fp != nullptr)
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Primary route: open the file generically. For a GRIB2 blob this drives
    // GRIBDataset::Open -> GRIBRasterBand::ReadGribData -> ReadGrib2Record
    // -> unpk_grib2 -> unpk_g2ncep -> g2_getfld -> g2_unpack7 and, depending on
    // the DRS template number parsed from Section 5, into simunpack /
    // comunpack / pngunpack -> gbits. The fuzzer's mutations of Section 5's
    // DRS template number (idrsnum) and the ndpts/nbits fields steer execution
    // into the PNG branch (idrsnum 40/41) and others.
    GDALDatasetH hDS = GDALOpenEx(MEM_FILENAME, GDAL_OF_RASTER | GDAL_OF_VERBOSE_ERROR,
                                  nullptr, nullptr, nullptr);

    if (hDS != nullptr)
    {
        // Exploration: force the band data read path (GRIBRasterBand::LoadData
        // -> ReadGribData -> ... -> gbits), which is the other caller of
        // ReadGribData and a distinct route into the same unchecked-count
        // region (sibling H7, and here exercises whatever packing the message
        // declared, including PNG).
        int nBands = GDALGetRasterCount(hDS);
        for (int iBand = 1; iBand <= nBands; ++iBand)
        {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, iBand);
            if (hBand == nullptr)
                continue;

            int nXSize = GDALGetRasterBandXSize(hBand);
            int nYSize = GDALGetRasterBandYSize(hBand);
            if (nXSize <= 0 || nYSize <= 0)
                continue;

            // Read a single scanline to trigger LoadData's decode path.
            int nReadX = nXSize > 256 ? 256 : nXSize;
            double *padfScan = static_cast<double *>(
                VSI_MALLOC2_VERBOSE(sizeof(double), nReadX));
            if (padfScan != nullptr)
            {
                CPLErr eErr = GDALRasterIO(hBand, GF_Read, 0, 0, nReadX, 1,
                                           padfScan, nReadX, 1, GDT_Float64,
                                           0, 0);
                (void)eErr;
                VSIFree(padfScan);
            }
        }

        GDALClose(hDS);
    }

    CPLPopErrorHandler();

    VSIUnlink(MEM_FILENAME);

    return 0;
}