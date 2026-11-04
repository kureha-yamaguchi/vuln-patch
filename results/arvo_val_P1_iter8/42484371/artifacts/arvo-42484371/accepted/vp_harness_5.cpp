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

// Public C API entry points that funnel into
//   GDALRasterBand::GetLockedBlockRef -> GDALMRFRasterBand::IReadBlock
//   -> LERC_Band::Decompress -> Lerc2::Decode -> ReadDataOneSweep / ReadTiles
// through callers NOT exercised by the existing checksum-only harness:
//   GDALGetRandomRasterSample, GDALGetRasterHistogramEx, GDALRasterBand::Fill
extern "C" int GDALGetRandomRasterSample( GDALRasterBandH, int, float * );

static void ensure_init()
{
    static bool done = false;
    if( !done )
    {
        // MRF/LERC is what we want; do not skip it.
        CPLSetConfigOption("GDAL_SKIP", "CAD");
        GDALAllRegister();
        done = true;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if( size == 0 )
        return 0;

    ensure_init();

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // --- Keep the reference harness's byte->API mapping EXACTLY ---
    // The whole (data,size) buffer becomes the in-memory file that GDALOpen
    // parses.  No prefix consumed, no re-encoding.  This is what makes the
    // recorded PoC a valid seed: the PoC file IS the MRF/LERC blob.
    const char *pszFilename = "/vsimem/gdal_lerc_onesweep";
    VSILFILE *fp = VSIFileFromMemBuffer(
        pszFilename,
        reinterpret_cast<GByte *>(const_cast<uint8_t *>(data)),
        static_cast<vsi_l_offset>(size), FALSE );
    if( fp == nullptr )
    {
        CPLPopErrorHandler();
        return 0;
    }
    VSIFCloseL(fp);

    GDALDatasetH hDS = nullptr;
    try
    {
        hDS = GDALOpen( pszFilename, GA_ReadOnly );
    }
    catch (...)
    {
        VSIUnlink(pszFilename);
        CPLPopErrorHandler();
        return 0;
    }

    if( hDS == nullptr )
    {
        VSIUnlink(pszFilename);
        CPLPopErrorHandler();
        return 0;
    }

    try
    {
        const int nBands = std::min(10, GDALGetRasterCount(hDS));
        const int nXSize = GDALGetRasterXSize(hDS);
        const int nYSize = GDALGetRasterYSize(hDS);

        // Guard against pathological block geometry (same spirit as reference).
        bool bOK = (nBands > 0 && nXSize > 0 && nYSize > 0);
        if( bOK && nBands > 0 )
        {
            int nBlockXSize = 0, nBlockYSize = 0;
            GDALGetBlockSize( GDALGetRasterBand(hDS, 1),
                              &nBlockXSize, &nBlockYSize );
            if( nBlockYSize <= 0 ||
                nBlockXSize > 10 * 1024 * 1024 / nBlockYSize )
                bOK = false;
        }

        if( bOK )
        {
            for( int i = 0; i < nBands; i++ )
            {
                GDALRasterBandH hBand = GDALGetRasterBand(hDS, i + 1);
                if( hBand == nullptr )
                    continue;

                // --- NEW ROUTE 1: random-sample reader ---
                // GDALGetRandomRasterSample -> GetLockedBlockRef -> IReadBlock
                // -> Decompress -> Decode.  This caller is in the region's
                // 'not yet exercised' list and reaches ReadTile/ReadTiles/
                // ReadDataOneSweep through a different outer path than the
                // checksum reader, so a block whose LERC2 header sets
                // readDataOneSweep!=0 exercises ReadDataOneSweep here.
                {
                    const int nSamples = 32;
                    float afSamples[32];
                    memset(afSamples, 0, sizeof(afSamples));
                    GDALGetRandomRasterSample( hBand, nSamples, afSamples );
                }

                // --- NEW ROUTE 2: histogram reader ---
                // GDALGetRasterHistogramEx -> GetHistogram -> GetLockedBlockRef
                // -> IReadBlock -> Decode.  Another unexercised caller of the
                // same block-decode machinery.
                {
                    GUIntBig anHist[64];
                    memset(anHist, 0, sizeof(anHist));
                    GDALGetRasterHistogramEx(
                        hBand,
                        -0.5, 255.5,
                        64, anHist,
                        /*bIncludeOutOfRange=*/FALSE,
                        /*bApproxOK=*/FALSE,
                        /*pfnProgress=*/nullptr,
                        /*pProgressData=*/nullptr );
                }

                // --- ANCHOR: the reference harness's own call ---
                // Reached LAST so that on the FIXED build the new routes above
                // have already run; on the VULNERABLE build the one-sweep /
                // tile decode overflow fires in whichever route hits it first.
                GDALChecksumImage( hBand, 0, 0,
                                   std::min(1024, nXSize),
                                   std::min(1024, nYSize) );
            }
        }
    }
    catch (...)
    {
        GDALClose(hDS);
        VSIUnlink(pszFilename);
        CPLPopErrorHandler();
        return 0;
    }

    GDALClose(hDS);
    VSIUnlink(pszFilename);
    CPLPopErrorHandler();
    return 0;
}