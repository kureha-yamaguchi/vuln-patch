#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_string.h"
#include "cpl_vsi.h"
#include "gdal_priv.h"
#include "gdal_utils.h"
#include "gdal_frmts.h"

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

static void EnsureInit()
{
    static bool bDone = false;
    if( bDone )
        return;
    bDone = true;
    CPLSetConfigOption("GDAL_DATA", "/tmp");
    CPLSetConfigOption("CPL_TMPDIR", "/tmp");
    CPLSetConfigOption("DISABLE_OPEN_REAL_NETCDF_FILES", "YES");
    CPLSetConfigOption("GDAL_PDF_RENDERING_OPTIONS", "RASTER,VECTOR");
    CPLSetConfigOption("GDAL_WMS_ABORT_CURL_REQUEST", "YES");
    // Keep deferred-strile load active, make libtiff tolerate crafted tags.
    GDALAllRegister();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    // Same bytes-to-API mapping as the reference harness: the whole fuzz
    // buffer becomes the in-memory tar archive, and we open the "in" member
    // as a TIFF.  The recorded PoC is a FUZZER_FRIENDLY_ARCHIVE containing an
    // "in" entry, so it seeds this harness directly.
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        static_cast<vsi_l_offset>(size), FALSE );
    if( fp != NULL )
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Divergence from the reference harness: instead of routing the source
    // dataset through GDALTranslate -> CreateCopy -> CopyWholeRaster (the
    // PoC's crash chain), we open the dataset READ-ONLY and drive block reads
    // directly.  For an NBITS<8 / odd-bits TIFF, reading a block runs through
    // GTiffOddBitsBand::IReadBlock, which calls IsBlockAvailable along a path
    // the CreateCopy fix does not cover (H5).
    GDALDatasetH hDS = GDALOpen( "/vsitar//vsimem/test.tar/in", GA_ReadOnly );

    if( hDS != NULL )
    {
        GDALDataset* poDS = reinterpret_cast<GDALDataset*>(hDS);

        const int nBands = poDS->GetRasterCount();
        const int nXSize = poDS->GetRasterXSize();
        const int nYSize = poDS->GetRasterYSize();

        // Cap the amount of work so the harness stays fast, but do NOT clamp
        // the controlling raster/block geometry: those fields come straight
        // from the crafted TIFF and are exactly what drives nBlockId past the
        // undersized strip arrays inside IsBlockAvailable.
        if( nBands > 0 && nBands <= 64 &&
            nXSize > 0 && nYSize > 0 &&
            static_cast<GIntBig>(nXSize) * nYSize <= 16 * 1024 * 1024 )
        {
            for( int iBand = 1; iBand <= nBands; ++iBand )
            {
                GDALRasterBand* poBand = poDS->GetRasterBand(iBand);
                if( poBand == NULL )
                    continue;

                // Route 1: block-by-block read via GetLockedBlockRef, which
                // dispatches to the concrete band class IReadBlock
                // (GTiffOddBitsBand::IReadBlock for NBITS<8 bands) and thence
                // into IsBlockAvailable with a block id derived from the
                // crafted image dimensions / rows-per-strip.
                int nBlockXSize = 0, nBlockYSize = 0;
                poBand->GetBlockSize(&nBlockXSize, &nBlockYSize);
                if( nBlockXSize > 0 && nBlockYSize > 0 )
                {
                    const int nBlocksPerRow =
                        (nXSize + nBlockXSize - 1) / nBlockXSize;
                    const int nBlocksPerCol =
                        (nYSize + nBlockYSize - 1) / nBlockYSize;

                    // Walk the block grid; bound the iteration so a huge
                    // block count can't stall the fuzzer, but still reach the
                    // last (highest-id) blocks where the undersized-array
                    // overflow lives.
                    const GIntBig nTotalBlocks =
                        static_cast<GIntBig>(nBlocksPerRow) * nBlocksPerCol;
                    if( nTotalBlocks > 0 && nTotalBlocks <= 65536 )
                    {
                        for( int iY = 0; iY < nBlocksPerCol; ++iY )
                        {
                            for( int iX = 0; iX < nBlocksPerRow; ++iX )
                            {
                                GDALRasterBlock* poBlock =
                                    poBand->GetLockedBlockRef(iX, iY, FALSE);
                                if( poBlock != NULL )
                                    poBlock->DropLock();
                            }
                        }
                    }
                    else
                    {
                        // Too many blocks to walk fully: still probe the
                        // corners, including the last block id, which is the
                        // one most likely to index past the strip arrays.
                        int coords[4][2] = {
                            {0, 0},
                            {nBlocksPerRow - 1, 0},
                            {0, nBlocksPerCol - 1},
                            {nBlocksPerRow - 1, nBlocksPerCol - 1}
                        };
                        for( int i = 0; i < 4; ++i )
                        {
                            GDALRasterBlock* poBlock =
                                poBand->GetLockedBlockRef(
                                    coords[i][0], coords[i][1], FALSE);
                            if( poBlock != NULL )
                                poBlock->DropLock();
                        }
                    }
                }

                // Route 2: GetMetadataItem(BLOCK_OFFSET/BLOCK_SIZE,...) is
                // another IsBlockAvailable caller.  Query an id derived from
                // the crafted geometry so the same undersized-array index is
                // exercised through the metadata path as well.  (Sibling of
                // the odd-bits read route.)
                {
                    char szName[64];
                    const GIntBig nLastRow =
                        static_cast<GIntBig>(nYSize) - 1;
                    snprintf(szName, sizeof(szName),
                             "BLOCK_OFFSET_%d_%d", 0,
                             static_cast<int>(nLastRow));
                    poBand->GetMetadataItem(szName, "TIFF");
                    snprintf(szName, sizeof(szName),
                             "BLOCK_SIZE_%d_%d", 0,
                             static_cast<int>(nLastRow));
                    poBand->GetMetadataItem(szName, "TIFF");
                }
            }

            // Route 3: a single small RasterIO read, which also flows down to
            // the odd-bits band IReadBlock for NBITS<8 data, giving the
            // fuzzer another way to reach the same indexing from a mutated
            // image geometry.
            {
                const int nRXSize = (nXSize > 256) ? 256 : nXSize;
                const int nRYSize = (nYSize > 256) ? 256 : nYSize;
                const size_t nPix = static_cast<size_t>(nRXSize) * nRYSize;
                if( nPix > 0 && nPix <= 256 * 256 )
                {
                    void* pBuf = VSIMalloc(nPix * sizeof(float));
                    if( pBuf != NULL )
                    {
                        poDS->RasterIO(
                            GF_Read, 0, 0, nRXSize, nRYSize,
                            pBuf, nRXSize, nRYSize, GDT_Float32,
                            1, NULL, 0, 0, 0, NULL );
                        VSIFree(pBuf);
                    }
                }
            }
        }

        GDALClose(hDS);
    }

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/test.tar");

    return 0;
}