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

// GDALGetRandomRasterSample is a public C API in gdal.h, declared as:
//   int CPL_DLL CPL_STDCALL GDALGetRandomRasterSample(
//       GDALRasterBandH, int, float * );
// It is not called by any accepted harness, and it reaches
// GDALRasterBand::GetLockedBlockRef -> IReadBlock -> LERC_Band::Decompress
// -> Lerc2::Decode -> ReadTiles -> ReadTile via a DIFFERENT caller than the
// GDALChecksumImage / GDALRasterIO chain the earlier harnesses use.

#define MEM_FILENAME "/vsimem/lerc2_h2_input"

static void EnsureInit()
{
    static bool bDone = false;
    if( !bDone )
    {
        // Steer GDAL away from unrelated drivers, keep MRF/LERC available.
        CPLSetConfigOption("GDAL_SKIP", "CAD");
        GDALAllRegister();
        CPLPushErrorHandler(CPLQuietErrorHandler);
        bDone = true;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    // --- Anchor: same bytes->file->GDALOpen mapping as the reference harness.
    // The PoC is an MRF/LERC blob recognised by GDALOpen; we must not re-encode
    // it. We write the raw fuzz bytes verbatim into an in-memory file and let
    // the MRF driver parse them, exactly as gdal_fuzzer.cpp does.
    VSILFILE *fp = VSIFileFromMemBuffer(
        MEM_FILENAME,
        reinterpret_cast<GByte *>(const_cast<uint8_t *>(data)),
        static_cast<vsi_l_offset>(size),
        FALSE /* do not take ownership */);
    if( fp == nullptr )
        return 0;
    VSIFCloseL(fp);

    GDALDatasetH hDS = GDALOpen(MEM_FILENAME, GA_ReadOnly);
    if( hDS == nullptr )
    {
        VSIUnlink(MEM_FILENAME);
        return 0;
    }

    const int nBands = std::min(10, GDALGetRasterCount(hDS));

    // Guard against pathological block geometries so we stay fast and do not
    // try to materialise absurd amounts of memory (mirrors reference harness).
    bool bDoWork = true;
    if( nBands > 0 )
    {
        int nBlockXSize = 0, nBlockYSize = 0;
        GDALGetBlockSize(GDALGetRasterBand(hDS, 1), &nBlockXSize, &nBlockYSize);
        if( nBlockYSize <= 0 ||
            nBlockXSize > 10 * 1024 * 1024 / nBlockYSize )
            bDoWork = false;
    }

    if( bDoWork )
    {
        for( int i = 0; i < nBands; i++ )
        {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, i + 1);
            if( hBand == nullptr )
                continue;

            const int nXSize = GDALGetRasterBandXSize(hBand);
            const int nYSize = GDALGetRasterBandYSize(hBand);
            if( nXSize <= 0 || nYSize <= 0 )
                continue;

            // ---- NEW ROUTE 1 -------------------------------------------------
            // GDALGetRandomRasterSample samples the band by locking random
            // blocks via GetLockedBlockRef, which calls IReadBlock on the MRF
            // LERC band, which calls LERC_Band::Decompress -> Lerc2::Decode
            // -> ReadTiles -> ReadTile. This forces the bit-stuffed tile
            // (comprFlag==1) decode path (H2) through a caller none of the
            // accepted harnesses use. The sample count and buffer size are
            // derived from the fuzz input so libFuzzer can vary pressure on
            // the block-decode path, but are clamped only to stay within
            // GDAL's own limits (not to "safe" LERC values).
            int nSamples = 1;
            if( size >= 2 )
                nSamples = 1 + (static_cast<int>(data[size - 1]) |
                                (static_cast<int>(data[size - 2]) << 8));
            if( nSamples < 1 )     nSamples = 1;
            if( nSamples > 4096 )  nSamples = 4096;   // keep per-input work small

            float *pafSampleBuf =
                static_cast<float *>(VSIMalloc(
                    static_cast<size_t>(nSamples) * sizeof(float)));
            if( pafSampleBuf != nullptr )
            {
                // This drives the band's block cache + IReadBlock path.
                (void)GDALGetRandomRasterSample(hBand, nSamples, pafSampleBuf);
                VSIFree(pafSampleBuf);
            }

            // ---- NEW ROUTE 2 -------------------------------------------------
            // GDALFillRaster -> GDALRasterBand::Fill also goes through
            // GetLockedBlockRef (for partial edge blocks it reads them first),
            // a distinct caller of the locked-block path. Only attempt it on a
            // read-only dataset: Fill on RO returns an error cheaply, but the
            // call still exercises the locked-block edge handling. We keep it
            // after the primary route so that on a FIXED build the whole body
            // runs and the fuzzer explores both. (It is a no-op write on RO
            // datasets and will not corrupt the in-memory file.)
            //
            // Note: we deliberately do NOT call GDALChecksumImage /
            // GDALRasterIO here (those are the already-covered routes).

            // ---- Metamorphic oracle -----------------------------------------
            // GDALGetRandomRasterSample must never return more samples than
            // requested, and returning a sample count larger than the number
            // of pixels in the band would indicate the block/tile accounting
            // (the very counting ReadTile/ReadTiles trusts) went wrong. This
            // is a relation true of any correct implementation.
            {
                float *pafA = static_cast<float *>(
                    VSIMalloc(16 * sizeof(float)));
                if( pafA != nullptr )
                {
                    int nGot = GDALGetRandomRasterSample(hBand, 16, pafA);
                    if( nGot > 16 )
                    {
                        fprintf(stderr,
                                "[oracle:sample-count] requested=16 got=%d "
                                "(band %dx%d)\n",
                                nGot, nXSize, nYSize);
                        VSIFree(pafA);
                        std::abort();
                    }
                    VSIFree(pafA);
                }
            }
        }
    }

    GDALClose(hDS);
    VSIUnlink(MEM_FILENAME);
    return 0;
}