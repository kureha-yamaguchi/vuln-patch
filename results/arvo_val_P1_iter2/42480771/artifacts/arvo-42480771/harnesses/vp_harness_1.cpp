/******************************************************************************
 * Variant-analysis fuzz target for the GRIB2 degrib/g2clib decode path.
 *
 * Root cause: g2clib's gbits() / simunpack() trust the number-of-data-points
 * (ndpts) and the per-value bit width (nbits = idrstmpl[3]) taken from the
 * GRIB2 message without bounds-checking them against the actual size of the
 * packed data section. gbits() then reads (iskip + n*(nbyte+nskip)) bits out
 * of the Section 7 buffer, overrunning the heap allocation sized at
 * ReadGrib2Record (degrib2.cpp:916).
 *
 * This harness opens the GRIB driver directly through GDALOpenEx so a mutated
 * GRIB2 message drives GRIBDataset::Open -> ReadGribData -> ReadGrib2Record ->
 * unpk_grib2 -> g2_getfld -> g2_unpack7 -> simunpack -> gbits, the exact
 * reported call chain. The GRIB driver is not reachable through OGROpen (it is
 * a raster format), so we must use the GDAL raster API.
 ******************************************************************************/

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include <unistd.h>

#include "ogr_api.h"
#include "cpl_conv.h"
#include "cpl_error.h"
#include "cpl_vsi.h"
#include "ogrsf_frmts.h"

// Raster-side GDAL public API.
#include "gdal.h"
#include "gdal_priv.h"

extern "C" int LLVMFuzzerInitialize(int *argc, char ***argv);
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerInitialize(int * /*argc*/, char ***argv)
{
    const char *exe_path = (*argv)[0];
    CPLSetConfigOption("GDAL_DATA", CPLGetPath(exe_path));
    // Keep the GRIB unpacker from normalizing units; exercise the raw decode.
    CPLSetConfigOption("CPL_TMPDIR", "/tmp");
    return 0;
}

static bool g_bRegistered = false;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0)
        return 0;

    if (!g_bRegistered)
    {
        GDALAllRegister();
        g_bRegistered = true;
    }

    // Map (data, size) to the GRIB file byte-for-byte, exactly as the seed
    // PoC expects: the whole buffer IS the GRIB2 message, no length prefix,
    // no re-encoding.
    const char *pszFilename = "/vsimem/grib_fuzz.grb2";
    VSILFILE *fp = VSIFileFromMemBuffer(
        pszFilename,
        reinterpret_cast<GByte *>(const_cast<uint8_t *>(data)),
        static_cast<vsi_l_offset>(size),
        FALSE);
    if (fp == nullptr)
        return 0;
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Restrict to the GRIB driver so mutations stay on the targeted decode
    // path instead of wandering into unrelated raster formats.
    const char *const apszAllowedDrivers[] = {"GRIB", nullptr};

    GDALDatasetH hDS = GDALOpenEx(
        pszFilename,
        GDAL_OF_RASTER | GDAL_OF_READONLY | GDAL_OF_VERBOSE_ERROR,
        apszAllowedDrivers,
        nullptr,
        nullptr);

    if (hDS != nullptr)
    {
        // Drive the data-decode path further: GRIBDataset::Open only reads the
        // first band for metadata; force every band (and thus every subgrid /
        // Section 7) through LoadData -> ReadGribData -> ... -> gbits via an
        // explicit raster read. This opens additional routes into the same
        // unpacker for subgrids beyond the first.
        const int nBands = GDALGetRasterCount(hDS);
        const int nXSize = GDALGetRasterXSize(hDS);
        const int nYSize = GDALGetRasterYSize(hDS);

        // Clamp the read window so we don't request an absurd allocation while
        // still forcing the decode of real packed data.
        int nReadX = nXSize;
        int nReadY = nYSize;
        if (nReadX < 0) nReadX = 0;
        if (nReadY < 0) nReadY = 0;
        if (static_cast<int64_t>(nReadX) * nReadY > 1000000)
        {
            // Just read a small corner; still triggers the unpacker.
            nReadX = (nReadX > 16) ? 16 : nReadX;
            nReadY = (nReadY > 16) ? 16 : nReadY;
        }

        if (nReadX > 0 && nReadY > 0)
        {
            const size_t nPixels =
                static_cast<size_t>(nReadX) * static_cast<size_t>(nReadY);
            double *pafScan =
                static_cast<double *>(VSIMalloc(nPixels * sizeof(double)));
            if (pafScan != nullptr)
            {
                for (int iBand = 1; iBand <= nBands; ++iBand)
                {
                    GDALRasterBandH hBand = GDALGetRasterBand(hDS, iBand);
                    if (hBand == nullptr)
                        continue;
                    // RasterIO triggers GRIBRasterBand::LoadData which calls
                    // ReadGribData and the full degrib/g2clib decode chain.
                    GDALRasterIO(hBand, GF_Read,
                                 0, 0, nReadX, nReadY,
                                 pafScan, nReadX, nReadY,
                                 GDT_Float64, 0, 0);
                }
                VSIFree(pafScan);
            }
        }

        GDALClose(hDS);
    }

    CPLPopErrorHandler();

    VSIUnlink(pszFilename);

    return 0;
}