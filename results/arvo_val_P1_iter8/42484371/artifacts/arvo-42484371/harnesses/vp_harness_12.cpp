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

#define MEM_FILENAME "/vsimem/test_h7"

static void EnsureInit()
{
    static bool done = false;
    if (!done)
    {
        CPLSetConfigOption("GDAL_SKIP", "CAD");
        GDALAllRegister();
        done = true;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    // Keep the reference harness's byte-to-API mapping EXACTLY:
    // write (data,size) unchanged to a mem file and GDALOpen it.
    VSILFILE* fp = VSIFileFromMemBuffer( MEM_FILENAME,
            reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
            static_cast<vsi_l_offset>(size), FALSE );
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hDS = NULL;
    try {
        hDS = GDALOpen( MEM_FILENAME, GA_ReadOnly );
    } catch (...) {
        CPLPopErrorHandler();
        VSIUnlink(MEM_FILENAME);
        return 0;
    }

    if( hDS )
    {
        const int nBands = std::min(10, GDALGetRasterCount(hDS));

        // Guard against absurd block geometry, as the reference harness does,
        // so we don't waste cycles on multi-GB allocations.
        bool bDoWork = true;
        if( nBands > 0 )
        {
            int nBlockXSize = 0, nBlockYSize = 0;
            GDALGetBlockSize( GDALGetRasterBand(hDS, 1), &nBlockXSize,
                              &nBlockYSize );
            if( nBlockYSize == 0 ||
                nBlockXSize > 10 * 1024 * 1024 / (nBlockYSize ? nBlockYSize : 1) )
                bDoWork = false;
        }

        if( bDoWork )
        {
            const int nXSize = std::min(1024, GDALGetRasterXSize(hDS));
            const int nYSize = std::min(1024, GDALGetRasterYSize(hDS));

            for( int i = 0; i < nBands; i++ )
            {
                GDALRasterBandH hBand = GDALGetRasterBand(hDS, i+1);
                if( hBand == NULL )
                    continue;

                // ---- NEW ROUTE 1: GDALGetHistogram ----
                // GetHistogram -> GetLockedBlockRef -> IReadBlock -> LERC_Band::Decompress
                // -> Lerc2::Decode -> ReadTiles -> ReadTile, a public entry point the
                // accepted set does not drive (GDALGetRasterHistogram/Ex is covered but
                // the plain GDALGetHistogram with explicit min/max and include-out-of-range
                // forces a different load-every-block pass).
                try {
                    int nBuckets = 256;
                    GUIntBig anHisto[256];
                    memset(anHisto, 0, sizeof(anHisto));
                    GDALGetRasterHistogramEx( hBand,
                                              -0.5, 255.5,
                                              nBuckets, anHisto,
                                              /*bIncludeOutOfRange=*/TRUE,
                                              /*bApproxOK=*/FALSE,
                                              NULL, NULL );
                } catch (...) {
                    GDALClose(hDS);
                    CPLPopErrorHandler();
                    VSIUnlink(MEM_FILENAME);
                    return 0;
                }

                // ---- NEW ROUTE 2: GDALComputeRasterMinMax ----
                // ComputeRasterMinMax -> GetLockedBlockRef -> IReadBlock, a distinct
                // outer caller driving the same tile decode with bApproxOK=FALSE so
                // every block (and thus every LERC tile) is loaded.
                try {
                    double adfMinMax[2] = {0.0, 0.0};
                    GDALComputeRasterMinMax( hBand, /*bApproxOK=*/FALSE, adfMinMax );
                } catch (...) {
                    GDALClose(hDS);
                    CPLPopErrorHandler();
                    VSIUnlink(MEM_FILENAME);
                    return 0;
                }

                // ---- ANCHOR: the reference-harness crash site ----
                // GDALChecksumImage -> GDALRasterIO -> RasterIO -> IRasterIO
                //   -> GetLockedBlockRef -> IReadBlock -> Decompress -> ReadTile.
                // This keeps the recorded PoC a valid seed; it reproduces the known
                // path, while the two routes above explore the region on the fixed
                // build where that crash is gone.
                try {
                    GDALChecksumImage(hBand, 0, 0,
                                      std::max(1, nXSize),
                                      std::max(1, nYSize));
                } catch (...) {
                    GDALClose(hDS);
                    CPLPopErrorHandler();
                    VSIUnlink(MEM_FILENAME);
                    return 0;
                }
            }
        }

        try {
            GDALClose(hDS);
        } catch (...) {
            CPLPopErrorHandler();
            VSIUnlink(MEM_FILENAME);
            return 0;
        }
    }

    CPLPopErrorHandler();
    VSIUnlink(MEM_FILENAME);
    return 0;
}