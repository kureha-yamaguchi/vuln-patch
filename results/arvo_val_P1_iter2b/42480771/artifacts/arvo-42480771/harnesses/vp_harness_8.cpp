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

#ifndef MEM_FILENAME
#define MEM_FILENAME "/vsimem/test"
#endif

extern "C" int LLVMFuzzerInitialize(int* argc, char*** argv);
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *buf, size_t len);

int LLVMFuzzerInitialize(int* /*argc*/, char*** argv)
{
    const char* exe_path = (*argv)[0];
    CPLSetConfigOption("GDAL_DATA", CPLGetPath(exe_path));
    return 0;
}

static void ReadFirstLine(GDALDatasetH hDS, int *pnX, int *pnY, int *pnBands)
{
    *pnX = GDALGetRasterXSize(hDS);
    *pnY = GDALGetRasterYSize(hDS);
    *pnBands = GDALGetRasterCount(hDS);
    int nBands = *pnBands;
    if( nBands > 4 ) nBands = 4;
    for( int i = 1; i <= nBands; i++ )
    {
        GDALRasterBandH hBand = GDALGetRasterBand(hDS, i);
        if( hBand == NULL )
            continue;
        int nBX = GDALGetRasterBandXSize(hBand);
        int nBY = GDALGetRasterBandYSize(hBand);
        if( nBX <= 0 || nBY <= 0 || nBX > 100000 )
            continue;
        double* padf = static_cast<double*>(
            VSIMalloc(sizeof(double) * static_cast<size_t>(nBX)));
        if( padf == NULL )
            continue;
        GDALRasterIO(hBand, GF_Read, 0, 0, nBX, 1,
                     padf, nBX, 1, GDT_Float64, 0, 0);
        VSIFree(padf);
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *buf, size_t len)
{
    VSILFILE* fp = VSIFileFromMemBuffer( MEM_FILENAME,
            reinterpret_cast<GByte*>(const_cast<uint8_t*>(buf)), len, FALSE );
    VSIFCloseL(fp);

    GDALAllRegister();
    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Option-set variation: toggle unit normalisation (affects ReadGribData).
    CPLSetConfigOption("GRIB_NORMALIZE_UNITS", (len & 1) ? "NO" : "YES");

    // Route 1: shared open path (GDAL_OF_SHARED branch of GDALOpenEx,
    // hash-set lookup, MarkAsShared) driving GRIBDataset::Open.
    int nX1 = -1, nY1 = -1, nB1 = -1;
    GDALDatasetH hDS = GDALOpenShared(MEM_FILENAME, GA_ReadOnly);
    if( hDS )
    {
        ReadFirstLine(hDS, &nX1, &nY1, &nB1);
        // Re-entrant shared open should return the same handle.
        GDALDatasetH hDS2 = GDALOpenShared(MEM_FILENAME, GA_ReadOnly);
        if( hDS2 )
        {
            if( hDS2 != hDS )
            {
                fprintf(stderr, "[oracle:shared] second GDALOpenShared returned different handle\n");
                std::abort();
            }
            GDALClose(hDS2);
        }
        GDALClose(hDS);
    }

    // Route 2: same bytes through a /vsisubfile/ view with plain GDALOpen.
    char szSub[128];
    snprintf(szSub, sizeof(szSub), "/vsisubfile/0_%lu,%s",
             static_cast<unsigned long>(len), MEM_FILENAME);
    GDALDatasetH hDS3 = GDALOpen(szSub, GA_ReadOnly);
    if( hDS3 )
    {
        int nX2 = -1, nY2 = -1, nB2 = -1;
        ReadFirstLine(hDS3, &nX2, &nY2, &nB2);
        if( nX1 >= 0 && (nX1 != nX2 || nY1 != nY2 || nB1 != nB2) )
        {
            fprintf(stderr, "[oracle:subfile] dims differ %dx%dx%d vs %dx%dx%d\n",
                    nX1, nY1, nB1, nX2, nY2, nB2);
            std::abort();
        }
        GDALClose(hDS3);
    }

    CPLSetConfigOption("GRIB_NORMALIZE_UNITS", NULL);
    CPLPopErrorHandler();
    VSIUnlink( MEM_FILENAME );
    return 0;
}