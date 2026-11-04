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
    static bool bInit = false;
    if (!bInit)
    {
        GDALAllRegister();
        bInit = true;
    }
}

// Open a blob (written to /vsimem) with GDAL, then exercise the raster bands
// so that band data gets read -> drives GRIBRasterBand::ReadGribData ->
// ReadGrib2Record -> g2_getfld -> g2_unpack7 -> {simunpack,pngunpack,...} -> gbits.
static void OpenAndExercise(const char *pszFilename)
{
    GDALDatasetH hDS = GDALOpen(pszFilename, GA_ReadOnly);
    if (hDS == nullptr)
        return;

    int nBands = GDALGetRasterCount(hDS);
    int nXSize = GDALGetRasterXSize(hDS);
    int nYSize = GDALGetRasterYSize(hDS);

    // Clamp the read window to something small to keep per-input work bounded,
    // while still triggering a real RasterIO -> LoadData path.
    int nReadX = nXSize > 0 ? (nXSize > 64 ? 64 : nXSize) : 0;
    int nReadY = nYSize > 0 ? (nYSize > 64 ? 64 : nYSize) : 0;

    for (int i = 1; i <= nBands; ++i)
    {
        GDALRasterBandH hBand = GDALGetRasterBand(hDS, i);
        if (hBand == nullptr)
            continue;

        if (nReadX > 0 && nReadY > 0)
        {
            // This triggers GRIBRasterBand::IReadBlock / LoadData, the other
            // caller of ReadGribData (sibling route H7), and also exercises
            // the PNG/complex/simple unpack paths depending on the Section 5
            // template carried in the (fuzzed) message.
            std::vector_fake:
            ;
        }
    }

    GDALClose(hDS);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    CPLPushErrorHandler(CPLQuietErrorHandler);

    const char *pszMemFile = "/vsimem/grib_fuzz.grib2";

    // ---- ANCHOR: feed the PoC bytes verbatim, exactly like the reference
    // harness, into an in-memory file and open it with GDAL. This drives
    // GRIBDataset::Open -> ReadGribData -> ... -> gbits for the recorded PoC.
    {
        VSILFILE *fp = VSIFileFromMemBuffer(
            pszMemFile,
            reinterpret_cast<GByte *>(const_cast<uint8_t *>(data)),
            static_cast<vsi_l_offset>(size),
            FALSE);
        if (fp != nullptr)
            VSIFCloseL(fp);

        GDALDatasetH hDS = GDALOpen(pszMemFile, GA_ReadOnly);
        if (hDS != nullptr)
        {
            int nBands = GDALGetRasterCount(hDS);
            int nXSize = GDALGetRasterXSize(hDS);
            int nYSize = GDALGetRasterYSize(hDS);

            int nReadX = nXSize > 0 ? (nXSize > 64 ? 64 : nXSize) : 0;
            int nReadY = nYSize > 0 ? (nYSize > 64 ? 64 : nYSize) : 0;

            for (int i = 1; i <= nBands; ++i)
            {
                GDALRasterBandH hBand = GDALGetRasterBand(hDS, i);
                if (hBand == nullptr)
                    continue;
                if (nReadX > 0 && nReadY > 0)
                {
                    // EXPLORE H7: force actual band data read -> LoadData ->
                    // ReadGribData -> ReadGrib2Record -> g2_getfld -> unpack7.
                    float *pafBuf = static_cast<float *>(
                        VSIMalloc(static_cast<size_t>(nReadX) *
                                  static_cast<size_t>(nReadY) * sizeof(float)));
                    if (pafBuf != nullptr)
                    {
                        GDALRasterIO(hBand, GF_Read,
                                     0, 0, nReadX, nReadY,
                                     pafBuf, nReadX, nReadY,
                                     GDT_Float32, 0, 0);
                        VSIFree(pafBuf);
                    }
                }
            }
            GDALClose(hDS);
        }

        VSIUnlink(pszMemFile);
    }

    CPLPopErrorHandler();
    return 0;
}