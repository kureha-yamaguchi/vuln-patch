#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_error.h"
#include "cpl_vsi.h"

#define GRIB_MEM_FILENAME "/vsimem/grib_h2_test"

extern "C" int LLVMFuzzerInitialize(int* argc, char*** argv);
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerInitialize(int* /*argc*/, char*** argv)
{
    const char* exe_path = (*argv)[0];
    CPLSetConfigOption("GDAL_DATA", CPLGetPath(exe_path));
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static bool bInit = false;
    if( !bInit )
    {
        GDALAllRegister();
        bInit = true;
    }

    // Keep the reference harness's byte-to-API mapping EXACTLY:
    // write the fuzz bytes verbatim into an in-memory file and open it.
    // The PoC is a full GRIB2 container; GDAL's GRIB driver routes it
    // through GRIBDataset::Open -> ReadGribData -> ReadGrib2Record ->
    // g2_getfld -> g2_unpack7 -> simunpack/pngunpack/comunpack -> gbits.
    VSILFILE* fp = VSIFileFromMemBuffer(
        GRIB_MEM_FILENAME,
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        static_cast<vsi_l_offset>(size), FALSE);
    if( fp != nullptr )
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Primary / anchor route: open the GRIB blob. This drives the PoC
    // exactly into the vulnerable unpack chain. For the H2 (pngunpack)
    // sibling, mutations of the PoC that flip DRS Template number to
    // 40/41 and inflate ndpts/nbits will route g2_unpack7 into pngunpack,
    // which calls gbits with the same unchecked declared counts.
    GDALDatasetH hDS = GDALOpenEx(GRIB_MEM_FILENAME,
                                  GDAL_OF_RASTER | GDAL_OF_VERBOSE_ERROR,
                                  nullptr, nullptr, nullptr);

    if( hDS != nullptr )
    {
        // EXPLORE: force the other caller of ReadGribData — band RasterIO /
        // LoadData — by reading pixel data from each band. This drives the
        // same ndpts/nbits -> gbits chain for subgrids and later bands,
        // a path the Open-time first-band probe does not cover.
        int nBands = GDALGetRasterCount(hDS);
        int nXSize = GDALGetRasterXSize(hDS);
        int nYSize = GDALGetRasterYSize(hDS);

        if( nXSize > 0 && nYSize > 0 && nBands > 0 )
        {
            // Cap the read size so per-input work stays small/fast.
            int nReadX = nXSize > 64 ? 64 : nXSize;
            int nReadY = nYSize > 64 ? 64 : nYSize;

            for( int b = 1; b <= nBands && b <= 8; ++b )
            {
                GDALRasterBandH hBand = GDALGetRasterBand(hDS, b);
                if( hBand == nullptr )
                    continue;

                size_t nPixels = static_cast<size_t>(nReadX) *
                                 static_cast<size_t>(nReadY);
                double* pafScan = static_cast<double*>(
                    VSI_MALLOC2_VERBOSE(sizeof(double), nPixels));
                if( pafScan != nullptr )
                {
                    GDALRasterIO(hBand, GF_Read, 0, 0, nReadX, nReadY,
                                 pafScan, nReadX, nReadY, GDT_Float64, 0, 0);
                    VSIFree(pafScan);
                }
            }
        }

        GDALClose(hDS);
    }

    CPLPopErrorHandler();

    VSIUnlink(GRIB_MEM_FILENAME);

    return 0;
}