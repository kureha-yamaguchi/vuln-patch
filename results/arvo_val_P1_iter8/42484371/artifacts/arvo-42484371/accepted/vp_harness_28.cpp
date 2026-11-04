#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <algorithm>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_vsi.h"
#include "gdal_alg.h"
#include "gdal_frmts.h"

// H4: Lerc2::ReadDataOneSweep.
//
// Route: build (or splice) a MRF+LERC2 container whose LERC2 blob carries a
// non-zero readDataOneSweep flag so Decode() takes the ReadDataOneSweep()
// branch (rather than ReadTiles()), reached through a PUBLIC entry point that
// no accepted harness uses on this region: GDALComputeRasterMinMax (which goes
// GDALRasterBand::ComputeRasterMinMax -> GetLockedBlockRef -> IReadBlock ->
// LERC_Band::Decompress -> Lerc2::Decode -> Lerc2::ReadDataOneSweep).
//
// The reference harness maps (data,size) straight into a /vsimem file opened by
// GDALOpen; we keep that mapping exactly so the recorded PoC still lands on the
// MRF/LERC decode path, then diverge by driving the data through
// ComputeRasterMinMax / ComputeBandStats instead of GDALChecksumImage.

static void EnsureInit()
{
    static bool inited = false;
    if( !inited )
    {
        CPLSetConfigOption("GDAL_SKIP", "CAD");
        GDALAllRegister();
        CPLPushErrorHandler(CPLQuietErrorHandler);
        inited = true;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    if( size == 0 )
        return 0;

    // Keep the reference harness's byte-to-API mapping for the PoC: hand the
    // raw bytes to GDALOpen via /vsimem, no prefix, no re-encoding.
    const char* pszMemFile = "/vsimem/test";

    VSILFILE* fp = VSIFileFromMemBuffer(
        pszMemFile,
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        static_cast<vsi_l_offset>(size), FALSE );
    if( fp == NULL )
        return 0;
    VSIFCloseL(fp);

    GDALDatasetH hDS = NULL;
    try
    {
        hDS = GDALOpen( pszMemFile, GA_ReadOnly );
    }
    catch( ... )
    {
        VSIUnlink(pszMemFile);
        return 0;
    }

    if( hDS == NULL )
    {
        VSIUnlink(pszMemFile);
        return 0;
    }

    try
    {
        const int nBands = std::min(10, GDALGetRasterCount(hDS));

        // Guard against absurd block sizes blowing up the cache/time.
        bool bDoWork = true;
        if( nBands > 0 )
        {
            int nBlockXSize = 0, nBlockYSize = 0;
            GDALGetBlockSize( GDALGetRasterBand(hDS, 1),
                              &nBlockXSize, &nBlockYSize );
            if( nBlockYSize == 0 ||
                nBlockXSize > 10 * 1024 * 1024 / (nBlockYSize ? nBlockYSize : 1) )
                bDoWork = false;
        }

        const int nXSize = GDALGetRasterXSize(hDS);
        const int nYSize = GDALGetRasterYSize(hDS);
        if( nXSize <= 0 || nYSize <= 0 )
            bDoWork = false;

        if( bDoWork )
        {
            for( int i = 0; i < nBands; i++ )
            {
                GDALRasterBandH hBand = GDALGetRasterBand(hDS, i + 1);
                if( hBand == NULL )
                    continue;

                // NEW ROUTE #1: ComputeRasterMinMax drives
                // GetLockedBlockRef -> IReadBlock -> LERC_Band::Decompress ->
                // Lerc2::Decode -> ReadDataOneSweep/ReadTiles. This is a public
                // entry point not used by the accepted set for this region.
                double adfMinMax[2] = { 0.0, 0.0 };
                GDALComputeRasterMinMax( hBand, FALSE, adfMinMax );

                // NEW ROUTE #2: band statistics -> same block fetch machinery
                // with a different outer caller / internal sweep.
                double dfMin = 0, dfMax = 0, dfMean = 0, dfStdDev = 0;
                GDALComputeRasterStatistics( hBand, FALSE,
                                             &dfMin, &dfMax, &dfMean, &dfStdDev,
                                             NULL, NULL );

                // Also exercise a direct RasterIO over a single block row, which
                // reaches the decode path too and lets the fuzzer vary the
                // exact tile/sweep geometry that is read.
                const int nReadX = std::min(256, nXSize);
                GByte* pabyLine = static_cast<GByte*>(
                    VSIMalloc(static_cast<size_t>(nReadX) * 8) );
                if( pabyLine != NULL )
                {
                    GDALRasterIO( hBand, GF_Read,
                                  0, 0, nReadX, 1,
                                  pabyLine, nReadX, 1,
                                  GDT_Float64, 0, 0 );
                    VSIFree(pabyLine);
                }
            }
        }
    }
    catch( ... )
    {
        GDALClose(hDS);
        VSIUnlink(pszMemFile);
        return 0;
    }

    GDALClose(hDS);
    VSIUnlink(pszMemFile);
    return 0;
}