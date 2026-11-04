#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include <unistd.h>
#include "ogr_api.h"
#include "cpl_conv.h"
#include "cpl_error.h"
#include "cpl_vsi.h"
#include "ogrsf_frmts.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>

#define GRIB_MEM_FILENAME "/vsimem/grib_root_cause.grb"

extern "C" int LLVMFuzzerInitialize(int* argc, char*** argv);
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *buf, size_t len);

int LLVMFuzzerInitialize(int* /*argc*/, char*** argv)
{
    const char* exe_path = (*argv)[0];
    CPLSetConfigOption("GDAL_DATA", CPLGetPath(exe_path));
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *buf, size_t len)
{
    // Same bytes-to-API mapping as the reference harness: raw buffer as an
    // in-memory file.
    VSILFILE* fp = VSIFileFromMemBuffer( GRIB_MEM_FILENAME,
            reinterpret_cast<GByte*>(const_cast<uint8_t*>(buf)), len, FALSE );
    VSIFCloseL(fp);

    GDALAllRegister();
    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Toggle unit normalisation (different f_unit path in ReadGrib2Record)
    // without altering the input bytes.
    const bool bNormalize = (len == 0) ? true : ((buf[len - 1] & 1) == 0);
    CPLSetConfigOption("GRIB_NORMALIZE_UNITS", bNormalize ? "YES" : "NO");

    // New route: identify the driver first, then open through the
    // shared-dataset path restricted to the identified/GRIB driver.
    const char* pszDrv = "GRIB";
    GDALDriverH hDrv = GDALIdentifyDriver(GRIB_MEM_FILENAME, NULL);
    if( hDrv != NULL )
    {
        const char* pszShort = GDALGetDriverShortName(hDrv);
        if( pszShort != NULL && strcmp(pszShort, "GRIB") != 0 )
            pszDrv = "GRIB"; // still force GRIB to probe the region
    }
    const char* const apszAllowed[] = { pszDrv, NULL };

    GDALDatasetH hDS = GDALOpenEx( GRIB_MEM_FILENAME,
                                   GDAL_OF_RASTER | GDAL_OF_SHARED |
                                   GDAL_OF_READONLY,
                                   apszAllowed, NULL, NULL );
    if( hDS )
    {
        double adfGT[6];
        GDALGetGeoTransform(hDS, adfGT);
        (void)GDALGetProjectionRef(hDS);
        (void)GDALGetMetadataItem(hDS, "DESCRIPTION", NULL);

        const int nXSize = GDALGetRasterXSize(hDS);
        const int nYSize = GDALGetRasterYSize(hDS);
        const int nBands = GDALGetRasterCount(hDS);
        const bool bSmall = nXSize > 0 && nYSize > 0 &&
            static_cast<GIntBig>(nXSize) * nYSize <= 10 * 1000 * 1000;

        // Bands > 1 go through GRIBRasterBand::LoadData -> ReadGribData with
        // a non-zero subgrid number, a different entry into g2_getfld.
        for( int i = 1; bSmall && i <= nBands && i <= 16; i++ )
        {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, i);
            if( hBand == NULL )
                continue;
            (void)GDALGetMetadataItem(hBand, "GRIB_ELEMENT", NULL);
            int nBlockX = 0, nBlockY = 0;
            GDALGetBlockSize(hBand, &nBlockX, &nBlockY);
            if( nBlockX > 0 && nBlockY > 0 &&
                static_cast<GIntBig>(nBlockX) * nBlockY <= 10 * 1000 * 1000 )
            {
                const GDALDataType eDT = GDALGetRasterDataType(hBand);
                const int nDTSize = GDALGetDataTypeSize(eDT) / 8;
                void* pBlock = VSI_MALLOC3_VERBOSE(nBlockX, nBlockY,
                                                   nDTSize > 0 ? nDTSize : 8);
                if( pBlock )
                {
                    GDALReadBlock(hBand, 0, 0, pBlock);
                    CPLFree(pBlock);
                }
            }
            double adfMinMax[2];
            GDALComputeRasterMinMax(hBand, FALSE, adfMinMax);
        }

        // Whole-dataset read through the dataset-level IO path.
        if( bSmall && nBands > 0 && nBands <= 16 &&
            static_cast<GIntBig>(nXSize) * nYSize * nBands <= 10 * 1000 * 1000 )
        {
            double* padf = static_cast<double*>(
                VSI_MALLOC3_VERBOSE(nXSize, nYSize,
                                    sizeof(double) * nBands));
            if( padf )
            {
                GDALDatasetRasterIO(hDS, GF_Read, 0, 0, nXSize, nYSize,
                                    padf, nXSize, nYSize, GDT_Float64,
                                    nBands, NULL, 0, 0, 0);
                CPLFree(padf);
            }
        }
        GDALClose(hDS);
    }

    CPLSetConfigOption("GRIB_NORMALIZE_UNITS", NULL);
    CPLPopErrorHandler();
    VSIUnlink( GRIB_MEM_FILENAME );
    return 0;
}