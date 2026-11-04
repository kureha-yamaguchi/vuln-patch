/******************************************************************************
 * GRIB2 variant-analysis harness.
 *
 * Root cause under study: gbits() (gdal/frmts/grib/degrib18/g2clib-1.0.4/gbits.c)
 * reads *(in+l_index) with l_index derived from (nbits*ndpts)/8, but neither
 * simunpack() nor g2_unpack7() validate that the packed Section 7 payload is
 * actually long enough to hold ndpts values of nbits bits each. The Section 7
 * buffer sized at degrib2.cpp:916 can be far smaller than nbits*ndpts/8, so
 * gbits walks off the end -> heap-buffer-overflow READ.
 *
 * Sibling bugs live anywhere that the same "trust the declared count/width
 * against an unvalidated packed buffer" assumption is made: the simple packing
 * path (simunpack -> gbits), the complex packing path (comunpack -> gbits),
 * the PNG/JPEG2000 paths, etc. All of those are reached through the same public
 * API: GDALOpenEx on a GRIB file, which drives GRIBDataset::Open ->
 * ReadGribData -> ReadGrib2Record -> ... -> g2_unpack7.
 *
 * We keep the reference harness's bytes->API mapping (raw bytes become the
 * file contents via a /vsimem file) so the recorded PoC remains a valid seed,
 * then diverge by explicitly opening with the GRIB driver and exercising the
 * raster read path (band I/O), which drives the under-fuzzed unpack code even
 * harder than a generic open.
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

#include "gdal.h"
#include "gdal_priv.h"

extern "C" int LLVMFuzzerInitialize(int* argc, char*** argv);
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerInitialize(int* /*argc*/, char*** argv)
{
    const char* exe_path = (*argv)[0];
    CPLSetConfigOption("GDAL_DATA", CPLGetPath(exe_path));
    // Make sure the GRIB driver (and everything else) is available.
    GDALAllRegister();
    return 0;
}

static bool g_registered = false;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0)
        return 0;

    if (!g_registered)
    {
        GDALAllRegister();
        g_registered = true;
    }

    // Same bytes->API mapping as the reference harness: the raw fuzz bytes
    // become the file contents, exposed through /vsimem. No length prefix,
    // no re-encoding -- the recorded PoC stays a valid seed.
    const char *pszFilename = "/vsimem/grib_fuzz.grib2";
    VSILFILE *fp = VSIFileFromMemBuffer(
        pszFilename,
        reinterpret_cast<GByte *>(const_cast<uint8_t *>(data)),
        static_cast<vsi_l_offset>(size),
        FALSE);
    if (fp == nullptr)
        return 0;
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Restrict probing to the GRIB driver so mutations stay on the GRIB2
    // unpack path (g2_unpack7 -> simunpack/comunpack -> gbits) that the
    // crash report names, instead of wandering into unrelated format probes.
    const char *const apszAllowedDrivers[] = { "GRIB", nullptr };

    // This is the exact crash path: GDALOpenEx -> GRIBDataset::Open ->
    // GRIBRasterBand::ReadGribData -> ReadGrib2Record -> unpk_grib2 ->
    // unpk_g2ncep -> g2_getfld -> g2_unpack7 -> simunpack -> gbits.
    GDALDatasetH hDS = GDALOpenEx(pszFilename,
                                  GDAL_OF_RASTER | GDAL_OF_VERBOSE_ERROR,
                                  apszAllowedDrivers,
                                  nullptr, nullptr);

    if (hDS != nullptr)
    {
        // GRIBDataset::Open already reads band 1's data during Open (the
        // crash frame), but the full unpack of every band only happens on
        // explicit read. Drive each band through RasterIO so the complex /
        // PNG / JPEG2000 unpack siblings (reached via GRIBRasterBand::
        // LoadData -> ReadGribData -> ... -> gbits) are exercised too.
        const int nBands = GDALGetRasterCount(hDS);
        const int nXSize = GDALGetRasterXSize(hDS);
        const int nYSize = GDALGetRasterYSize(hDS);

        // Keep allocations bounded; we only need to trip the unpacker.
        if (nXSize > 0 && nYSize > 0 &&
            static_cast<int64_t>(nXSize) * nYSize <= 4 * 1024 * 1024)
        {
            for (int iBand = 1; iBand <= nBands && iBand <= 8; ++iBand)
            {
                GDALRasterBandH hBand = GDALGetRasterBand(hDS, iBand);
                if (hBand == nullptr)
                    continue;

                // Read a modest window; this routes into LoadData and the
                // GRIB2 unpack code for bands not already decoded at Open.
                const int nReadX = (nXSize < 256) ? nXSize : 256;
                const int nReadY = (nYSize < 256) ? nYSize : 256;

                double *pBuf = static_cast<double *>(
                    VSIMalloc3(sizeof(double), nReadX, nReadY));
                if (pBuf == nullptr)
                    continue;

                CPLErr eErr = GDALRasterIO(hBand, GF_Read,
                                           0, 0, nReadX, nReadY,
                                           pBuf, nReadX, nReadY,
                                           GDT_Float64, 0, 0);
                (void)eErr;
                VSIFree(pBuf);
            }
        }

        GDALClose(hDS);
    }

    CPLPopErrorHandler();

    VSIUnlink(pszFilename);

    return 0;
}