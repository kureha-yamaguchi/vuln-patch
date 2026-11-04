#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include <unistd.h>
#include <algorithm>
#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_vsi.h"
#include "gdal_alg.h"
#include "gdal_frmts.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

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

static void InitOnce()
{
    static bool bInit = false;
    if( !bInit )
    {
        CPLSetConfigOption("GDAL_SKIP", "CAD");
        GDALAllRegister();
        bInit = true;
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *buf, size_t len)
{
    InitOnce();

    // Same bytes-to-API mapping as the reference harness: the whole input is
    // the in-memory file, so the recorded PoC remains a valid seed and the
    // fuzzer can mutate it into any driver's container.
    VSILFILE* fp = VSIFileFromMemBuffer( MEM_FILENAME,
            reinterpret_cast<GByte*>(const_cast<uint8_t*>(buf)), len, FALSE );
    if( fp == NULL )
        return 0;
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);
    GDALDatasetH hDS = GDALOpen( MEM_FILENAME, GA_ReadOnly );
    if( hDS )
    {
        const int nBands = std::min(10, GDALGetRasterCount(hDS));
        const int nXSize = GDALGetRasterXSize(hDS);
        const int nYSize = GDALGetRasterYSize(hDS);

        // Guard against absurd geometry that would make the per-line
        // allocations pathological, but do NOT clamp the fields that drive
        // the decode path (they are what we want the fuzzer to vary).
        bool bReasonable = (nXSize > 0 && nYSize > 0 &&
                            (GIntBig)nXSize * nYSize < (GIntBig)64 * 1024 * 1024);

        if( bReasonable && nBands > 0 )
        {
            int nBlockXSize = 0, nBlockYSize = 0;
            GDALGetBlockSize( GDALGetRasterBand(hDS, 1),
                              &nBlockXSize, &nBlockYSize );
            bool bDoIt = true;
            if( nBlockYSize > 0 &&
                nBlockXSize > 10 * 1024 * 1024 / nBlockYSize )
                bDoIt = false;

            if( bDoIt )
            {
                const int nReadX = std::min(1024, nXSize);
                const int nReadY = std::min(1024, nYSize);

                for( int i = 0; i < nBands; i++ )
                {
                    GDALRasterBandH hBand = GDALGetRasterBand(hDS, i + 1);
                    if( hBand == NULL )
                        continue;

                    // NEW ROUTE #1: GDALGetHistogram drives
                    // GDALRasterBand::GetHistogram -> GetLockedBlockRef ->
                    // IReadBlock, a GetLockedBlockRef caller NOT exercised by
                    // the GDALChecksumImage set. This decodes every block of
                    // the raster into fixed-size block buffers exactly like the
                    // crash path, but through a distinct public entry point.
                    {
                        GUIntBig anHist[256];
                        memset(anHist, 0, sizeof(anHist));
                        GDALGetRasterHistogramEx(
                            hBand, -0.5, 255.5, 256, anHist,
                            /*bIncludeOutOfRange=*/FALSE,
                            /*bApproxOK=*/FALSE,
                            /*pfnProgress=*/NULL, /*pProgressData=*/NULL);
                    }

                    // NEW ROUTE #2: direct block-by-block RasterIO over the
                    // whole band. This re-enters GDALRasterBand::RasterIO ->
                    // IRasterIO -> GetLockedBlockRef -> IReadBlock (the H6
                    // common caller) but with an explicit full-raster read and
                    // a non-Byte buffer type, so the per-block decode is
                    // re-run against a buffer whose element width differs from
                    // the driver's native type. Any over-advance in the tile
                    // decode past the source blob still manifests here.
                    {
                        const GDALDataType eBufType = GDT_Int32;
                        const int nPixSize = (int)sizeof(GInt32);
                        void* pLine = VSIMalloc((size_t)nReadX * nPixSize);
                        if( pLine )
                        {
                            for( int iLine = 0; iLine < nReadY; iLine++ )
                            {
                                if( GDALRasterIO( hBand, GF_Read,
                                                  0, iLine, nReadX, 1,
                                                  pLine, nReadX, 1,
                                                  eBufType, 0, 0 ) != CE_None )
                                    break;
                            }
                            VSIFree(pLine);
                        }
                    }
                }
            }
        }
        GDALClose(hDS);
    }
    CPLPopErrorHandler();

    VSIUnlink(MEM_FILENAME);
    return 0;
}