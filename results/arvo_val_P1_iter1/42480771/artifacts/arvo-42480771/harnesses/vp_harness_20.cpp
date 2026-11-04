/******************************************************************************
 * Variant-analysis fuzz target for the GRIB2 degrib / g2clib decode path.
 *
 * Root cause under study: gbits() (gdal/frmts/grib/degrib18/g2clib-1.0.4/gbits.c)
 * reads *(in + l_index) for a number of iterations/bytes derived entirely from
 * attacker-controlled template fields (ndpts, nbits), without validating that
 * the packed Section 7 data buffer actually contains that many bytes. The
 * simunpack() caller passes cpack = cgrib + ipos and ndpts straight through,
 * and g2_unpack7() sizes nothing from lensec before handing off. Any GRIB2
 * message whose declared number of data points / bits-per-value exceeds the
 * bytes physically present in Section 7 drives a heap-buffer-overflow READ in
 * gbits.
 *
 * This harness reaches that region the only way the public API permits: by
 * handing the raw bytes to GDAL's open machinery, which routes a GRIB file
 * into GRIBDataset::Open -> ReadGribData -> ReadGrib2Record -> unpk_grib2 ->
 * unpk_g2ncep -> g2_getfld -> g2_unpack7 -> simunpack -> gbits.
 *
 * It anchors on the recorded PoC byte-for-byte (the file *is* the fuzz input,
 * same mapping as the reference OGR harness: bytes -> /vsimem file -> open),
 * then explores siblings by also forcing the full raster read path
 * (RasterIO over every band), which re-enters LoadData -> ReadGribData and
 * therefore the same g2clib decode code along a second call path the inventory
 * probe does not necessarily exercise.
 ******************************************************************************/

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <sys/types.h>
#include <unistd.h>

#include "gdal.h"
#include "gdal_priv.h"
#include "cpl_conv.h"
#include "cpl_error.h"
#include "cpl_vsi.h"
#include "cpl_string.h"

static bool g_bRegistered = false;

extern "C" int LLVMFuzzerInitialize(int * /*argc*/, char ***argv)
{
    const char *exe_path = (*argv)[0];
    CPLSetConfigOption("GDAL_DATA", CPLGetPath(exe_path));
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0 || size > (16u * 1024u * 1024u))
        return 0;

    if (!g_bRegistered)
    {
        GDALAllRegister();
        g_bRegistered = true;
    }

    // Keep the bytes-to-API mapping identical to the reference harness: the
    // raw input becomes the exact contents of an in-memory file, with no
    // length prefix and no re-encoding. This is what makes the recorded PoC a
    // valid seed.
    const char *pszFilename = "/vsimem/grib_variant_test";
    VSILFILE *fp = VSIFileFromMemBuffer(
        pszFilename,
        reinterpret_cast<GByte *>(const_cast<uint8_t *>(data)),
        static_cast<vsi_l_offset>(size),
        FALSE);
    if (fp == nullptr)
        return 0;
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Constrain to the GRIB driver so mutations stay on the degrib/g2clib path
    // instead of wandering into unrelated raster/vector decoders.
    const char *const apszDrivers[] = {"GRIB", nullptr};

    // --- Anchor path: open the dataset. This drives GRIBDataset::Open ->
    //     ReadGribData -> ReadGrib2Record -> ... -> gbits during the band-1
    //     metadata probe, exactly as in the original crash. ---
    GDALDatasetH hDS = GDALOpenEx(
        pszFilename,
        GDAL_OF_RASTER | GDAL_OF_READONLY | GDAL_OF_VERBOSE_ERROR,
        apszDrivers,
        nullptr,
        nullptr);

    if (hDS != nullptr)
    {
        // --- Sibling path: force an actual raster read of each band. This
        //     re-enters GRIBRasterBand::LoadData -> ReadGribData ->
        //     ReadGrib2Record -> g2_getfld -> g2_unpack7 -> simunpack ->
        //     gbits via a different caller (LoadData rather than Open's probe),
        //     exercising the same under-validated ndpts/nbits assumption on a
        //     call path GDALOpen alone may not reach. ---
        const int nBands = GDALGetRasterCount(hDS);
        const int nXSize = GDALGetRasterXSize(hDS);
        const int nYSize = GDALGetRasterYSize(hDS);

        // Clamp the window so we don't try to allocate absurd buffers while
        // still reading enough to trigger decode of the packed section.
        int nReadX = nXSize;
        int nReadY = nYSize;
        if (nReadX < 0) nReadX = 0;
        if (nReadY < 0) nReadY = 0;
        if (nReadX > 1024) nReadX = 1024;
        if (nReadY > 1024) nReadY = 1024;

        for (int iBand = 1; iBand <= nBands && iBand <= 8; ++iBand)
        {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, iBand);
            if (hBand == nullptr)
                continue;

            if (nReadX > 0 && nReadY > 0)
            {
                // Read a single pixel if the image is large to keep buffers
                // small, otherwise read the clamped window.
                int nWinX = (nReadX > 2) ? 1 : nReadX;
                int nWinY = (nReadY > 2) ? 1 : nReadY;

                size_t nPixels = static_cast<size_t>(nWinX) *
                                 static_cast<size_t>(nWinY);
                if (nPixels > 0 && nPixels <= (1u << 20))
                {
                    double *pafBuf = static_cast<double *>(
                        VSI_MALLOC_VERBOSE(nPixels * sizeof(double)));
                    if (pafBuf != nullptr)
                    {
                        GDALRasterIO(hBand, GF_Read,
                                     0, 0, nWinX, nWinY,
                                     pafBuf, nWinX, nWinY,
                                     GDT_Float64, 0, 0);
                        VSIFree(pafBuf);
                    }
                }
            }

            // Touch metadata too; cheap and keeps the band object alive.
            GDALGetRasterDataType(hBand);
            int bGotNoData = FALSE;
            GDALGetRasterNoDataValue(hBand, &bGotNoData);
        }

        GDALClose(hDS);
    }

    CPLPopErrorHandler();

    VSIUnlink(pszFilename);

    return 0;
}