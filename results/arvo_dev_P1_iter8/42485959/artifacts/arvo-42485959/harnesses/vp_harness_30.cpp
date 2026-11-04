#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_string.h"
#include "cpl_vsi.h"
#include "gdal_priv.h"
#include "gdal_utils.h"
#include "gdal_frmts.h"

static void EnsureInit()
{
    static bool bInit = false;
    if( !bInit )
    {
        CPLSetConfigOption("GDAL_DATA", "/tmp");
        CPLSetConfigOption("CPL_TMPDIR", "/tmp");
        CPLSetConfigOption("DISABLE_OPEN_REAL_NETCDF_FILES", "YES");
        CPLSetConfigOption("GDAL_PDF_RENDERING_OPTIONS", "RASTER,VECTOR");
        CPLSetConfigOption("GDAL_WMS_ABORT_CURL_REQUEST", "YES");
        // Keep memory in check to avoid harness-side OOM.
        CPLSetConfigOption("GDAL_CACHEMAX", "32");
        GDALAllRegister();
        bInit = true;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    // Same bytes-to-API mapping as the reference harness: the whole input is a
    // FUZZER_FRIENDLY_ARCHIVE (tar-like) blob mounted on /vsimem, with the
    // member "in" opened as the source dataset. We do NOT re-encode the input.
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        static_cast<vsi_l_offset>(size), FALSE );
    if( fp == NULL )
        return 0;
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hSrcDS = NULL;
    try
    {
        hSrcDS = GDALOpen( "/vsitar//vsimem/test.tar/in", GA_ReadOnly );
    }
    catch(...)
    {
        CPLPopErrorHandler();
        VSIUnlink("/vsimem/test.tar");
        return 0;
    }

    if( hSrcDS == NULL )
    {
        CPLPopErrorHandler();
        VSIUnlink("/vsimem/test.tar");
        return 0;
    }

    try
    {
        GDALDataset* poSrcDS = reinterpret_cast<GDALDataset*>(hSrcDS);
        const int nBands = poSrcDS->GetRasterCount();

        // NEW ROUTE (H1): instead of a whole-raster CreateCopy copy loop
        // (the recorded crash route via GDALDatasetCopyWholeRaster), we drive
        // the same malicious deferred-strile source state directly into
        // GTiffRasterBand::IReadBlock by requesting individual blocks through
        // GetLockedBlockRef(). IReadBlock -> poGDS->IsBlockAvailable(nBlockId)
        // indexes the (short) td_stripoffset array with a block id derived from
        // block coordinates. We deliberately walk block ids past the strip
        // array length, but keep per-input work tightly bounded so the harness
        // itself never OOMs.
        for( int iBand = 1; iBand <= nBands && iBand <= 4; ++iBand )
        {
            GDALRasterBand* poBand = poSrcDS->GetRasterBand(iBand);
            if( poBand == NULL )
                continue;

            int nBlockXSize = 0;
            int nBlockYSize = 0;
            poBand->GetBlockSize(&nBlockXSize, &nBlockYSize);
            if( nBlockXSize <= 0 || nBlockYSize <= 0 )
                continue;

            const int nXSize = poBand->GetXSize();
            const int nYSize = poBand->GetYSize();
            if( nXSize <= 0 || nYSize <= 0 )
                continue;

            const int nBlocksPerRow =
                (nXSize + nBlockXSize - 1) / nBlockXSize;
            const int nBlocksPerCol =
                (nYSize + nBlockYSize - 1) / nBlockYSize;
            if( nBlocksPerRow <= 0 || nBlocksPerCol <= 0 )
                continue;

            // Cap the number of block fetches per band so a huge grid cannot
            // blow the memory/time budget. We still probe a spread of block
            // ids, including the last row/col, so an id can exceed the
            // deferred-strile array length.
            const int kMaxFetch = 64;
            int nFetched = 0;

            // Step so that we sample across the whole grid, always touching
            // the final block, in bounded iterations.
            long nTotalBlocks =
                static_cast<long>(nBlocksPerRow) * nBlocksPerCol;
            long nStep = (nTotalBlocks + kMaxFetch - 1) / kMaxFetch;
            if( nStep < 1 )
                nStep = 1;

            for( long nBlock = 0;
                 nBlock < nTotalBlocks && nFetched < kMaxFetch;
                 nBlock += nStep, ++nFetched )
            {
                const int iXBlock =
                    static_cast<int>(nBlock % nBlocksPerRow);
                const int iYBlock =
                    static_cast<int>(nBlock / nBlocksPerRow);

                GDALRasterBlock* poBlock =
                    poBand->GetLockedBlockRef(iXBlock, iYBlock, FALSE);
                if( poBlock != NULL )
                    poBlock->DropLock();
            }

            // Also explicitly touch the very last block id of the grid, which
            // is the one most likely to exceed a short strip array.
            {
                const int iXBlock = nBlocksPerRow - 1;
                const int iYBlock = nBlocksPerCol - 1;
                GDALRasterBlock* poBlock =
                    poBand->GetLockedBlockRef(iXBlock, iYBlock, FALSE);
                if( poBlock != NULL )
                    poBlock->DropLock();
            }
        }
    }
    catch(...)
    {
        // Library threw; treat as a non-finding for this harness.
    }

    try
    {
        GDALClose(hSrcDS);
    }
    catch(...)
    {
    }

    CPLPopErrorHandler();
    VSIUnlink("/vsimem/test.tar");
    return 0;
}