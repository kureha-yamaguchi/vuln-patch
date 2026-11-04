/******************************************************************************
 * GRIB2 unpack sibling-bug harness.
 *
 * Root cause (from crash report): gbits() in g2clib reads from the packed
 * data buffer (cpack = cgrib + ipos) using a bit offset / byte count derived
 * from untrusted template values (nbits = idrstmpl[3], ndpts, lensec) without
 * ever checking that those bits stay inside the GRIB message buffer that was
 * allocated in ReadGrib2Record (degrib2.cpp:916). simunpack / comunpack /
 * pngunpack all forward these unvalidated lengths straight into gbits, which
 * then does  *(in + l_index)  past the end of the heap allocation.
 *
 * The only public route into this code is the GRIB driver's Open() path,
 * reached by GDALOpenEx. So we drive the fuzzed bytes into GDALOpenEx exactly
 * the way the reference OGR harness feeds bytes into OGROpen: wrap them in a
 * /vsimem file and open it. We additionally force the raster side (GDALOpenEx
 * with GDAL_OF_RASTER) which is what actually instantiates GRIBDataset::Open
 * -> ReadGribData -> ReadGrib2Record -> g2_getfld -> g2_unpack7 -> simunpack
 * -> gbits, the exact faulting chain. We then also walk the raster bands to
 * exercise GRIBRasterBand::LoadData, the second caller of ReadGribData, so a
 * sibling that only trips on the per-band read path is reachable too.
 ******************************************************************************/

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "gdal.h"
#include "gdal_priv.h"
#include "cpl_conv.h"
#include "cpl_error.h"
#include "cpl_vsi.h"

#ifndef GRIB_MEM_FILENAME
#define GRIB_MEM_FILENAME "/vsimem/grib_fuzz.grib2"
#endif

extern "C" int LLVMFuzzerInitialize(int *argc, char ***argv);
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerInitialize(int * /*argc*/, char ***argv)
{
    const char *exe_path = (*argv)[0];
    CPLSetConfigOption("GDAL_DATA", CPLGetPath(exe_path));
    // Keep behaviour deterministic and the unpack path active.
    CPLSetConfigOption("GRIB_NORMALIZE_UNITS", "YES");
    GDALAllRegister();
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0 || size > 10 * 1024 * 1024)
        return 0;

    // Mirror the reference harness's bytes-to-API mapping: the raw PoC bytes
    // become the file contents, no length prefix, no re-encoding. FALSE => we
    // keep ownership of the buffer; VSIFileFromMemBuffer does not copy.
    VSILFILE *fp = VSIFileFromMemBuffer(
        GRIB_MEM_FILENAME,
        reinterpret_cast<GByte *>(const_cast<uint8_t *>(data)),
        static_cast<vsi_l_offset>(size),
        FALSE);
    if (fp == nullptr)
        return 0;
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Restrict to GRIB so mutations don't wander off into unrelated drivers,
    // while still letting the GRIB driver's own Identify/Open decide.
    const char *const apszDrivers[] = { "GRIB", nullptr };

    // Primary path: raster open. This is GDALOpenEx -> GRIBDataset::Open ->
    // GRIBRasterBand::ReadGribData -> ReadGrib2Record -> g2_getfld ->
    // g2_unpack7 -> simunpack/comunpack/pngunpack -> gbits.
    GDALDatasetH hDS = GDALOpenEx(
        GRIB_MEM_FILENAME,
        GDAL_OF_RASTER | GDAL_OF_READONLY | GDAL_OF_VERBOSE_ERROR,
        apszDrivers, nullptr, nullptr);

    if (hDS != nullptr)
    {
        // Exercise LoadData() for every band: this is the *other* caller of
        // ReadGribData (GRIBRasterBand::LoadData), re-driving the same
        // untrusted template values through the unpack chain on a per-band
        // basis -- a sibling of the Open-time read.
        const int nBands = GDALGetRasterCount(hDS);
        for (int iBand = 1; iBand <= nBands; ++iBand)
        {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, iBand);
            if (hBand == nullptr)
                continue;

            int nXSize = GDALGetRasterBandXSize(hBand);
            int nYSize = GDALGetRasterBandYSize(hBand);

            // Clamp the read to something sane but still force one scanline
            // worth of actual decode through RasterIO -> LoadData -> gbits.
            if (nXSize <= 0 || nYSize <= 0)
                continue;
            if (nXSize > 4096) nXSize = 4096;

            double *padfScan =
                static_cast<double *>(VSI_MALLOC2_VERBOSE(sizeof(double), nXSize));
            if (padfScan != nullptr)
            {
                CPLErr eErr = GDALRasterIO(hBand, GF_Read,
                                           0, 0, nXSize, 1,
                                           padfScan, nXSize, 1,
                                           GDT_Float64, 0, 0);
                (void)eErr;
                VSIFree(padfScan);
            }
        }

        GDALClose(hDS);
    }

    CPLPopErrorHandler();

    VSIUnlink(GRIB_MEM_FILENAME);
    CPLErrorReset();
    return 0;
}