#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include <unistd.h>
#include "ogr_api.h"
#include "cpl_conv.h"
#include "cpl_error.h"
#include "cpl_vsi.h"
#include "ogrsf_frmts.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "gdal.h"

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
    // Same bytes-to-API mapping as the reference harness: the raw input is
    // exposed as an in-memory file, no re-encoding.
    VSILFILE* fp = VSIFileFromMemBuffer( MEM_FILENAME,
            reinterpret_cast<GByte*>(const_cast<uint8_t*>(buf)), len, FALSE );
    if( fp == NULL )
        return 0;
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Alternate unit-normalisation path inside ReadGrib2Record / ReadGribData.
    CPLSetConfigOption("GRIB_NORMALIZE_UNITS", (len & 1) ? "NO" : "YES");

    // New route: shared-dataset open path (GDALOpenShared -> GDALOpenEx with
    // GDAL_OF_SHARED -> shared hash-set lookup -> GRIBDataset::Open ->
    // ReadGribData -> ReadGrib2Record -> unpk_grib2 -> g2_getfld -> ...).
    GDALDatasetH hDS = GDALOpenShared( MEM_FILENAME, GA_ReadOnly );
    if( hDS )
    {
        // Second shared open must hand back the very same object (reference).
        GDALDatasetH hDS2 = GDALOpenShared( MEM_FILENAME, GA_ReadOnly );
        if( hDS2 && hDS2 != hDS )
        {
            fprintf(stderr, "[oracle:shared-open] second GDALOpenShared "
                            "returned a different dataset\n");
            std::abort();
        }

        const int nBands = GDALGetRasterCount(hDS);
        const int nX = GDALGetRasterXSize(hDS);
        const int nY = GDALGetRasterYSize(hDS);
        const int nMaxBands = nBands < 10 ? nBands : 10;
        if( nX > 0 && nY > 0 &&
            static_cast<GIntBig>(nX) * nY < 10 * 1000 * 1000 )
        {
            for( int i = 1; i <= nMaxBands; i++ )
            {
                GDALRasterBandH hBand = GDALGetRasterBand(hDS, i);
                if( hBand == NULL )
                    continue;
                (void)GDALGetOverviewCount(hBand);
                // Each checksum forces GRIBRasterBand::LoadData, which goes
                // back through ReadGribData -> g2_getfld -> g2_unpack7 for
                // the band's own subgrid number.
                CPLErrorReset();
                const int c1 = GDALChecksumImage(hBand, 0, 0, nX, nY);
                const bool bErr1 = CPLGetLastErrorType() == CE_Failure;
                CPLErrorReset();
                const int c2 = GDALChecksumImage(hBand, 0, 0, nX, nY);
                const bool bErr2 = CPLGetLastErrorType() == CE_Failure;
                if( !bErr1 && !bErr2 && c1 != c2 )
                {
                    fprintf(stderr, "[oracle:checksum-stable] band %d "
                                    "checksum %d != %d on re-read\n",
                            i, c1, c2);
                    std::abort();
                }
            }
        }

        if( hDS2 )
            GDALClose(hDS2);
        GDALClose(hDS);
    }

    CPLSetConfigOption("GRIB_NORMALIZE_UNITS", NULL);
    CPLPopErrorHandler();
    VSIUnlink( MEM_FILENAME );
    return 0;
}