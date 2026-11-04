/******************************************************************************
 * Sibling-bug harness for the GRIB2 g2clib gbits() heap-buffer-overflow.
 *
 * Root cause: g2_unpack7 / simunpack / comunpack / gbits read bits from the
 * Section-7 packed data buffer driven by ndpts and nbits taken from the DRS
 * template, with no validation that lensec (the section length / allocated
 * message buffer) actually contains that many bits.  gbits() walks
 * in[l_index] past the end of the message.
 *
 * The only public route in is the GRIB raster driver, reached through
 * GDALOpenEx (GDALOpen).  We feed the fuzzed bytes as a /vsimem/ GRIB file,
 * exactly as the reference harness maps bytes -> API (VSIFileFromMemBuffer +
 * open-by-filename, no re-encoding), then drive the dataset deeper by reading
 * raster bands, which forces GRIBRasterBand::ReadGribData ->
 * ReadGrib2Record -> unpk_grib2 -> g2_getfld -> g2_unpack7 -> simunpack ->
 * gbits.
 *
 * Mutations of the recorded PoC vary ndpts / nbits / section lengths and so
 * explore other ways of violating the same "message is long enough" assumption.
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
#include "cpl_string.h"

static bool g_initialized = false;

extern "C" int LLVMFuzzerInitialize(int * /*argc*/, char ***argv)
{
    const char *exe_path = (*argv)[0];
    CPLSetConfigOption("GDAL_DATA", CPLGetPath(exe_path));
    // During fuzzing, we want the GRIB driver to actually attempt decoding.
    CPLSetConfigOption("CPL_TMPDIR", "/tmp");
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8)
        return 0;

    if (!g_initialized)
    {
        GDALAllRegister();
        g_initialized = true;
    }

    const char *pszFilename = "/vsimem/grib_fuzz.grb";

    // Same bytes-to-API mapping as the reference harness: hand the raw bytes
    // straight to a /vsimem file, no length prefix, no re-encoding.
    VSILFILE *fp = VSIFileFromMemBuffer(
        pszFilename,
        reinterpret_cast<GByte *>(const_cast<uint8_t *>(data)),
        static_cast<vsi_l_offset>(size),
        FALSE);
    if (fp == nullptr)
        return 0;
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Restrict to GRIB so mutated inputs don't wander into unrelated drivers,
    // and to keep the path focused on the vulnerable region.
    const char *const apszAllowedDrivers[] = {"GRIB", nullptr};

    GDALDatasetH hDS = GDALOpenEx(
        pszFilename,
        GDAL_OF_RASTER | GDAL_OF_READONLY,
        apszAllowedDrivers,
        nullptr,
        nullptr);

    if (hDS != nullptr)
    {
        // Driving the bands pushes execution through ReadGribData ->
        // ReadGrib2Record -> g2_getfld -> g2_unpack7 -> simunpack/comunpack ->
        // gbits, i.e. the under-fuzzed decode path.  Open() already triggers
        // band 1's ReadGribData, but reading the remaining bands exercises
        // additional subgrids / templates (sibling call paths).
        const int nBands = GDALGetRasterCount(hDS);
        const int nXSize = GDALGetRasterXSize(hDS);
        const int nYSize = GDALGetRasterYSize(hDS);

        for (int iBand = 1; iBand <= nBands; ++iBand)
        {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, iBand);
            if (hBand == nullptr)
                continue;

            int nBlockXSize = 0, nBlockYSize = 0;
            GDALGetBlockSize(hBand, &nBlockXSize, &nBlockYSize);

            // Bound the amount of work / memory for pathological sizes while
            // still forcing an actual pixel decode (which re-enters LoadData /
            // the g2clib unpackers).
            if (nXSize > 0 && nYSize > 0 &&
                static_cast<int64_t>(nXSize) * nYSize <= (16 * 1024 * 1024))
            {
                const int nReadX = (nXSize > 256) ? 256 : nXSize;
                const int nReadY = (nYSize > 256) ? 256 : nYSize;
                if (nReadX > 0 && nReadY > 0)
                {
                    size_t bufCount =
                        static_cast<size_t>(nReadX) * static_cast<size_t>(nReadY);
                    double *pafScan =
                        static_cast<double *>(VSI_MALLOC2_VERBOSE(
                            bufCount, sizeof(double)));
                    if (pafScan != nullptr)
                    {
                        GDALRasterIO(hBand, GF_Read,
                                     0, 0, nReadX, nReadY,
                                     pafScan, nReadX, nReadY,
                                     GDT_Float64, 0, 0);
                        VSIFree(pafScan);
                    }
                }
            }
        }

        GDALClose(hDS);
    }

    CPLPopErrorHandler();

    VSIUnlink(pszFilename);

    return 0;
}