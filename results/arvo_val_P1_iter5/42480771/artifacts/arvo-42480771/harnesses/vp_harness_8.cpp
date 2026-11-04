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

#define MEM_FILENAME "/vsimem/test.grib2"

static void DoOpen(const char* pszFilename)
{
    // Open with all kinds allowed, quietly.
    GDALDatasetH hDS = GDALOpenEx(pszFilename, GDAL_OF_RASTER | GDAL_OF_VERBOSE_ERROR,
                                  nullptr, nullptr, nullptr);
    if( hDS != nullptr )
    {
        // Force band data reads (drives GRIBRasterBand::LoadData ->
        // ReadGribData -> ReadGrib2Record -> g2_getfld -> unpack path).
        int nBands = GDALGetRasterCount(hDS);
        for( int b = 1; b <= nBands && b <= 8; b++ )
        {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, b);
            if( hBand == nullptr )
                continue;
            int nXSize = GDALGetRasterBandXSize(hBand);
            int nYSize = GDALGetRasterBandYSize(hBand);
            if( nXSize <= 0 || nYSize <= 0 )
                continue;
            // Read a single scanline to trigger decode without huge work.
            int nReadX = nXSize > 256 ? 256 : nXSize;
            double adfBuf[256];
            CPLErr eErr = GDALRasterIO(hBand, GF_Read,
                                       0, 0, nReadX, 1,
                                       adfBuf, nReadX, 1,
                                       GDT_Float64, 0, 0);
            (void)eErr;
        }
        GDALClose(hDS);
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // Initialise GDAL once.
    static bool bInit = false;
    if( !bInit )
    {
        GDALAllRegister();
        bInit = true;
    }

    if( size == 0 )
        return 0;

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // ANCHOR: feed the fuzz bytes verbatim to the GRIB driver, exactly like the
    // reference harness turns (buf,len) into an in-memory file that GDALOpen
    // reads. This keeps the recorded PoC a valid seed and drives the
    // Open -> ReadGribData -> ReadGrib2Record -> g2_getfld -> g2_unpack7 ->
    // (sim/com/png)unpack -> gbits chain.
    {
        VSILFILE* fp = VSIFileFromMemBuffer(
            MEM_FILENAME,
            reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
            static_cast<vsi_l_offset>(size), FALSE);
        if( fp != nullptr )
        {
            VSIFCloseL(fp);
            DoOpen(MEM_FILENAME);
            VSIUnlink(MEM_FILENAME);
        }
    }

    // EXPLORE: re-open restricting to the GRIB driver with a different config
    // (do not normalize units) to vary the decode path through the same bytes,
    // probing the PNG/complex/spectral DRS branches of g2_unpack7 that the
    // fuzzer's mutations can steer idrsnum into.
    {
        const char* apszDrivers[] = { "GRIB", nullptr };
        CPLSetConfigOption("GRIB_NORMALIZE_UNITS", "NO");

        VSILFILE* fp = VSIFileFromMemBuffer(
            MEM_FILENAME,
            reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
            static_cast<vsi_l_offset>(size), FALSE);
        if( fp != nullptr )
        {
            VSIFCloseL(fp);
            GDALDatasetH hDS = GDALOpenEx(
                MEM_FILENAME, GDAL_OF_RASTER,
                apszDrivers, nullptr, nullptr);
            if( hDS != nullptr )
            {
                int nBands = GDALGetRasterCount(hDS);
                for( int b = 1; b <= nBands && b <= 8; b++ )
                {
                    GDALRasterBandH hBand = GDALGetRasterBand(hDS, b);
                    if( hBand == nullptr )
                        continue;
                    int nXSize = GDALGetRasterBandXSize(hBand);
                    int nYSize = GDALGetRasterBandYSize(hBand);
                    if( nXSize <= 0 || nYSize <= 0 )
                        continue;
                    int nReadX = nXSize > 256 ? 256 : nXSize;
                    double adfBuf[256];
                    CPLErr eErr = GDALRasterIO(hBand, GF_Read,
                                               0, 0, nReadX, 1,
                                               adfBuf, nReadX, 1,
                                               GDT_Float64, 0, 0);
                    (void)eErr;
                }
                GDALClose(hDS);
            }
            VSIUnlink(MEM_FILENAME);
        }

        CPLSetConfigOption("GRIB_NORMALIZE_UNITS", nullptr);
    }

    CPLPopErrorHandler();
    CPLErrorReset();

    return 0;
}