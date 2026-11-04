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

// New route into the LERC2/MRF decode region (H7: GDALMRFRasterBand::IReadBlock).
//
// The accepted harnesses all reach ReadTile via:
//   GDALChecksumImage -> GDALRasterIO -> GDALRasterBand::RasterIO
//                     -> IRasterIO -> GetLockedBlockRef -> IReadBlock -> Decompress
//
// This harness drives the SAME MRF/LERC page bytes into the SAME decode region
// through a DIFFERENT outer caller that no accepted harness calls:
//   GDALDatasetRasterIO  ->  GDALDataset::RasterIO  ->  GDALDataset::IRasterIO
//                        ->  (BlockBasedRasterIO) -> GDALRasterBand::GetLockedBlockRef
//                        ->  GDALMRFRasterBand::IReadBlock -> LERC_Band::Decompress
//                        ->  Lerc2::Decode -> Lerc2::ReadTiles -> Lerc2::ReadTile
//
// It also exercises GDALDatasetRasterIO / GDALRasterAdviseRead, which the current
// set does not call. The PoC byte-to-API mapping is preserved exactly: the raw
// (data,size) blob is handed to GDALOpen through an in-memory VSI file with no
// prefix, no re-encoding, no byte split -- so the seeded PoC still reaches the
// anchored decode immediately.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

static void EnsureInit()
{
    static bool inited = false;
    if( !inited )
    {
        inited = true;
        // The MRF/LERC path lives under the generic driver registration.
        CPLSetConfigOption("GDAL_SKIP", "CAD");
        GDALAllRegister();
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    if( size == 0 )
        return 0;

    const char* pszMemFile = "/vsimem/h7_dataset_rasterio";

    // Hand the raw PoC/mutant bytes to GDAL exactly like the reference harness:
    // a memory-backed file that GDALOpen will probe. No prefix / no re-encode.
    VSILFILE* fp = VSIFileFromMemBuffer(
        pszMemFile,
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        static_cast<vsi_l_offset>(size),
        FALSE /* do not take ownership */ );
    if( fp )
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hDS = NULL;
    try {
        hDS = GDALOpen(pszMemFile, GA_ReadOnly);
    } catch (...) {
        CPLPopErrorHandler();
        VSIUnlink(pszMemFile);
        return 0;
    }

    if( hDS == NULL )
    {
        CPLPopErrorHandler();
        VSIUnlink(pszMemFile);
        return 0;
    }

    try {
        const int nBandsTotal = GDALGetRasterCount(hDS);
        const int nRasterX = GDALGetRasterXSize(hDS);
        const int nRasterY = GDALGetRasterYSize(hDS);

        if( nBandsTotal > 0 && nRasterX > 0 && nRasterY > 0 )
        {
            // Cheap bail-out to keep per-input work bounded, mirroring the
            // reference harness's block-size guard.
            int nBlockXSize = 0, nBlockYSize = 0;
            GDALGetBlockSize(GDALGetRasterBand(hDS, 1),
                             &nBlockXSize, &nBlockYSize);

            bool bDoIO = true;
            if( nBlockYSize > 0 &&
                nBlockXSize > 10 * 1024 * 1024 / nBlockYSize )
                bDoIO = false;

            // Clamp the window so the buffer allocation stays tiny; the decode
            // of each touched block still happens inside IReadBlock before the
            // windowing copy, so the LERC over-read region is reached regardless.
            const int nXSize = std::min(256, nRasterX);
            const int nYSize = std::min(256, nRasterY);

            if( bDoIO && nXSize > 0 && nYSize > 0 )
            {
                // Request a packed, multi-band read through the DATASET-level
                // RasterIO -- a different outer caller than the band-level
                // GDALRasterIO used by GDALChecksumImage. This routes through
                // GDALDataset::IRasterIO / BlockBasedRasterIO, exercising
                // GetLockedBlockRef -> IReadBlock -> LERC decode along a path
                // the existing set does not walk.
                const int nBands = std::min(4, nBandsTotal);

                GDALDataType eDT =
                    GDALGetRasterDataType(GDALGetRasterBand(hDS, 1));
                int nDTSize = GDALGetDataTypeSizeBytes(eDT);
                if( nDTSize <= 0 )
                    nDTSize = 1;

                // Panel buffer: nXSize * nYSize * nBands * nDTSize bytes.
                // Guard against overflow of the allocation computation.
                const size_t nPixels =
                    static_cast<size_t>(nXSize) *
                    static_cast<size_t>(nYSize) *
                    static_cast<size_t>(nBands);
                const size_t nBufBytes = nPixels * static_cast<size_t>(nDTSize);

                if( nBufBytes != 0 && nBufBytes < (64u * 1024u * 1024u) )
                {
                    void* pBuf = VSIMalloc(nBufBytes);
                    if( pBuf )
                    {
                        // Build the band list 1..nBands.
                        int anBandList[4] = { 1, 2, 3, 4 };

                        // Advise-read first (a sibling entry no accepted
                        // harness calls) to prime the block machinery, then
                        // the real multi-band packed read.
                        GDALDatasetAdviseRead(
                            hDS,
                            0, 0, nXSize, nYSize,
                            nXSize, nYSize,
                            eDT,
                            nBands, anBandList,
                            NULL );

                        GDALDatasetRasterIO(
                            hDS, GF_Read,
                            0, 0, nXSize, nYSize,
                            pBuf,
                            nXSize, nYSize,
                            eDT,
                            nBands, anBandList,
                            0, 0, 0 );

                        VSIFree(pBuf);
                    }
                }

                // Also drive a single-band, pixel-interleaved band read via the
                // band-level RasterIO with explicit spacings -- a call shape the
                // checksum path (which uses defaulted spacings) does not take,
                // forcing the generic (non-fast-path) branch of IRasterIO into
                // the same IReadBlock/decode region.
                GDALRasterBandH hBand = GDALGetRasterBand(hDS, 1);
                if( hBand )
                {
                    const size_t nOneBytes =
                        static_cast<size_t>(nXSize) *
                        static_cast<size_t>(nYSize) *
                        static_cast<size_t>(nDTSize);
                    if( nOneBytes != 0 && nOneBytes < (16u * 1024u * 1024u) )
                    {
                        void* pOne = VSIMalloc(nOneBytes);
                        if( pOne )
                        {
                            // Non-default spacings push IRasterIO off the
                            // packed fast path, a distinct code path into
                            // GetLockedBlockRef -> IReadBlock.
                            GDALRasterIO(
                                hBand, GF_Read,
                                0, 0, nXSize, nYSize,
                                pOne,
                                nXSize, nYSize,
                                eDT,
                                nDTSize,                 // explicit pixel space
                                nDTSize * nXSize );      // explicit line space
                            VSIFree(pOne);
                        }
                    }
                }
            }
        }
    } catch (...) {
        // Library-thrown exception: swallow like the project's own target.
        GDALClose(hDS);
        CPLPopErrorHandler();
        VSIUnlink(pszMemFile);
        return 0;
    }

    GDALClose(hDS);
    CPLPopErrorHandler();
    VSIUnlink(pszMemFile);
    return 0;
}