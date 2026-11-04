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

#include <cstdio>
#include <cstdlib>
#include <cstring>

#ifndef MEM_FILENAME
#define MEM_FILENAME "/vsimem/test.grb"
#endif

extern "C" int LLVMFuzzerInitialize(int* argc, char*** argv);
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *buf, size_t len);

int LLVMFuzzerInitialize(int* /*argc*/, char*** argv)
{
    const char* exe_path = (*argv)[0];
    CPLSetConfigOption("GDAL_DATA", CPLGetPath(exe_path));
    GDALAllRegister();
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *buf, size_t len)
{
    VSILFILE* fp = VSIFileFromMemBuffer( MEM_FILENAME,
            reinterpret_cast<GByte*>(const_cast<uint8_t*>(buf)), len, FALSE );
    if( fp == NULL )
        return 0;
    VSIFCloseL(fp);

    GDALAllRegister();
    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Toggle unit normalisation using a byte of the input (does not alter
    // the bytes passed to the driver); exercises both f_unit branches.
    const bool bNormalize = (len > 20) ? ((buf[len - 1] & 1) == 0) : true;
    CPLSetConfigOption("GRIB_NORMALIZE_UNITS", bNormalize ? "YES" : "NO");

    const char* const apszAllowed[] = { "GRIB", NULL };
    // Most direct route: GDALOpenEx -> GRIBDataset::Open -> ReadGribData
    // (band 1, subgNum from inventory) -> ReadGrib2Record -> unpk_grib2 ->
    // g2_getfld -> g2_unpack7 -> simunpack/comunpack/... -> gbits
    GDALDatasetH hDS = GDALOpenEx( MEM_FILENAME,
                                   GDAL_OF_RASTER | GDAL_OF_READONLY,
                                   apszAllowed, NULL, NULL );
    if( hDS )
    {
        const int nBands = GDALGetRasterCount(hDS);
        const int nXSize = GDALGetRasterXSize(hDS);
        const int nYSize = GDALGetRasterYSize(hDS);
        (void)GDALGetMetadata(hDS, NULL);
        const int nMaxBands = nBands < 32 ? nBands : 32;
        for( int i = 1; i <= nMaxBands; i++ )
        {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, i);
            if( hBand == NULL )
                continue;
            (void)GDALGetMetadata(hBand, NULL);
            (void)GDALGetDescription(hBand);
            int bHasNoData = 0;
            (void)GDALGetRasterNoDataValue(hBand, &bHasNoData);
            if( nXSize > 0 && nYSize > 0 )
            {
                // Triggers GRIBRasterBand::LoadData -> ReadGribData with
                // this band's subgrid number (other subgrids of the message).
                double dfVal = 0.0;
                (void)GDALRasterIO(hBand, GF_Read, 0, 0, 1, 1,
                                   &dfVal, 1, 1, GDT_Float64, 0, 0);
                (void)GDALRasterIO(hBand, GF_Read, nXSize - 1, nYSize - 1,
                                   1, 1, &dfVal, 1, 1, GDT_Float64, 0, 0);
                if( (GIntBig)nXSize * nYSize <= 1000000 )
                {
                    double* padf = static_cast<double*>(
                        VSIMalloc3(nXSize, nYSize, sizeof(double)));
                    if( padf )
                    {
                        (void)GDALRasterIO(hBand, GF_Read, 0, 0,
                                           nXSize, nYSize, padf,
                                           nXSize, nYSize, GDT_Float64, 0, 0);
                        VSIFree(padf);
                    }
                }
            }
        }
        GDALClose(hDS);
    }

    CPLSetConfigOption("GRIB_NORMALIZE_UNITS", NULL);
    CPLPopErrorHandler();
    VSIUnlink( MEM_FILENAME );
    return 0;
}