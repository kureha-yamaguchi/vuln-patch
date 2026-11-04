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

// Keep the reference harness's byte-to-API mapping intact: the fuzz bytes are
// written verbatim into an in-memory file and opened by GDAL, which routes a raw
// Lerc2 blob through the MRF driver -> LERC_Band::Decompress -> Lerc2::Decode ->
// ReadTiles -> ReadTile -> BitStuffer2::Decode (the H2 site).  We then drive the
// decoded block through several extra RasterIO entry points so the same parsed
// Lerc2 state is replayed down additional call paths that all funnel back into
// GetLockedBlockRef -> IReadBlock -> Decompress -> ReadTile.

#define MEM_FILENAME "/vsimem/lerc2_h2_test"

static void ensure_init()
{
    static bool done = false;
    if( !done )
    {
        CPLSetConfigOption("GDAL_SKIP", "CAD");
        GDALAllRegister();
        CPLSetConfigOption("CPL_DEBUG", "OFF");
        done = true;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    ensure_init();

    if( size == 0 )
        return 0;

    // ---- Anchor: exactly the reference harness's mapping ----
    // Raw bytes -> in-memory file -> GDALOpen.  FALSE = GDAL does not own buf.
    VSILFILE* fp = VSIFileFromMemBuffer(
        MEM_FILENAME,
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        static_cast<vsi_l_offset>(size), FALSE );
    if( fp == nullptr )
        return 0;
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hDS = GDALOpen( MEM_FILENAME, GA_ReadOnly );

    if( hDS != nullptr )
    {
        const int nBands = std::min(10, GDALGetRasterCount(hDS));
        const int nXSize = GDALGetRasterXSize(hDS);
        const int nYSize = GDALGetRasterYSize(hDS);

        bool bDoWork = true;
        if( nBands > 0 && nXSize > 0 && nYSize > 0 )
        {
            int nBlockXSize = 0, nBlockYSize = 0;
            GDALGetBlockSize( GDALGetRasterBand(hDS, 1),
                              &nBlockXSize, &nBlockYSize );
            if( nBlockYSize == 0 ||
                nBlockXSize > 10 * 1024 * 1024 / nBlockYSize )
                bDoWork = false;
        }
        else
        {
            bDoWork = false;
        }

        if( bDoWork )
        {
            const int nCkXSize = std::min(1024, nXSize);
            const int nCkYSize = std::min(1024, nYSize);

            for( int i = 0; i < nBands; i++ )
            {
                GDALRasterBandH hBand = GDALGetRasterBand(hDS, i + 1);
                if( hBand == nullptr )
                    continue;

                // Route 1 (anchor): the exact crash path the PoC was shaped for.
                GDALChecksumImage( hBand, 0, 0, nCkXSize, nCkYSize );

                // Explore: drive the SAME parsed Lerc2 state into ReadTile via
                // additional RasterIO entry points.  Each of these forces a
                // block read (GetLockedBlockRef -> IReadBlock -> Decompress ->
                // Decode -> ReadTiles -> ReadTile -> BitStuffer2::Decode) along
                // call paths GDALChecksumImage does not take.  Mutations of the
                // single blob let the fuzzer vary BitStuffer2's numBits,
                // numElements and the trailing length (the H2 controlling
                // fields) and the per-tile comprFlag byte.

                const GDALDataType eDT = GDALGetRasterDataType(hBand);
                const int nDTSize = std::max(1, GDALGetDataTypeSizeBytes(eDT));

                // Route 2: a direct windowed RasterIO read of a 1-row strip.
                {
                    int w = std::min(256, nXSize);
                    if( w > 0 )
                    {
                        void* buf = VSIMalloc(
                            static_cast<size_t>(w) * nDTSize );
                        if( buf )
                        {
                            GDALRasterIO( hBand, GF_Read,
                                          0, 0, w, 1,
                                          buf, w, 1,
                                          eDT, 0, 0 );
                            VSIFree(buf);
                        }
                    }
                }

                // Route 3: full-band min/max, which also forces block reads
                // through GetLockedBlockRef on every block of the band.
                {
                    double adfMinMax[2] = { 0.0, 0.0 };
                    GDALComputeRasterMinMax( hBand, FALSE, adfMinMax );
                }

                // Route 4: a downsampled RasterIO read, exercising the
                // resampling branch of IRasterIO that still fetches the
                // underlying decompressed blocks.
                {
                    int w = std::min(64, nXSize);
                    int h = std::min(64, nYSize);
                    if( w > 0 && h > 0 )
                    {
                        void* buf = VSIMalloc(
                            static_cast<size_t>(w) * h * nDTSize );
                        if( buf )
                        {
                            GDALRasterIO( hBand, GF_Read,
                                          0, 0, nXSize, nYSize,
                                          buf, w, h,
                                          eDT, 0, 0 );
                            VSIFree(buf);
                        }
                    }
                }
            }
        }

        GDALClose(hDS);
    }

    CPLPopErrorHandler();

    // We created but do not own the memory buffer; just unlink the vsimem name.
    VSIUnlink(MEM_FILENAME);

    return 0;
}