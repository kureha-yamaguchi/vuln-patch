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
        // Keep memory budget small; avoid giant caches.
        CPLSetConfigOption("GDAL_CACHEMAX", "16");
        GDALAllRegister();
        bInit = true;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    // Keep the exact byte-to-API mapping of the reference harness:
    // the whole (data,size) buffer is the tar archive mounted at /vsimem/test.tar,
    // and the source dataset is opened from /vsitar//vsimem/test.tar/in .
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        static_cast<vsi_l_offset>(size), FALSE );
    if( fp != nullptr )
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hSrcDS = GDALOpen( "/vsitar//vsimem/test.tar/in", GA_ReadOnly );
    if( hSrcDS != nullptr )
    {
        GDALDataset* poDS = reinterpret_cast<GDALDataset*>(hSrcDS);

        const int nBands = poDS->GetRasterCount();
        const int nXSize = poDS->GetRasterXSize();
        const int nYSize = poDS->GetRasterYSize();

        // Only proceed with sane, small rasters to stay within memory budget.
        // The deferred-strile overflow we're probing is about block-id vs
        // strip-array length, not about huge raster size, so small dimensions
        // are sufficient and keep us fast.
        if( nBands >= 1 && nBands <= 16 &&
            nXSize > 0 && nXSize <= 4096 &&
            nYSize > 0 && nYSize <= 4096 )
        {
            // Route H1: read raster data block-by-block via the band's
            // IReadBlock path (GetLockedBlockRef), which calls
            // IsBlockAvailable(nBlockId) with ids derived from block coords.
            // Reaching blocks beyond the deferred-strile array length triggers
            // the same unchecked td_stripoffset[nBlockId] read.
            for( int iBand = 1; iBand <= nBands; ++iBand )
            {
                GDALRasterBand* poBand = poDS->GetRasterBand(iBand);
                if( poBand == nullptr )
                    continue;

                int nBlockXSize = 0, nBlockYSize = 0;
                poBand->GetBlockSize(&nBlockXSize, &nBlockYSize);
                if( nBlockXSize <= 0 || nBlockYSize <= 0 )
                    continue;

                const int nBlocksPerRow =
                    (nXSize + nBlockXSize - 1) / nBlockXSize;
                const int nBlocksPerCol =
                    (nYSize + nBlockYSize - 1) / nBlockYSize;

                if( nBlocksPerRow <= 0 || nBlocksPerCol <= 0 )
                    continue;

                // Bound the number of block fetches so we never do heavy work
                // on degenerate tilings; the overflow is hit on the first
                // out-of-range block, so a modest cap is plenty.
                const long nMaxBlocks = 1024;
                long nDone = 0;

                for( int iY = 0; iY < nBlocksPerCol && nDone < nMaxBlocks; ++iY )
                {
                    for( int iX = 0; iX < nBlocksPerRow && nDone < nMaxBlocks;
                         ++iX )
                    {
                        // GetLockedBlockRef -> IReadBlock -> IsBlockAvailable
                        GDALRasterBlock* poBlock =
                            poBand->GetLockedBlockRef(iX, iY, TRUE);
                        if( poBlock != nullptr )
                            poBlock->DropLock();
                        ++nDone;
                    }
                }

                // Also exercise the data-coverage-status sibling path, which
                // likewise indexes the strip arrays via IsBlockAvailable, but
                // keep the query windows tiny to avoid big allocations.
                for( int iY = 0; iY < nBlocksPerCol && iY < 4; ++iY )
                {
                    for( int iX = 0; iX < nBlocksPerRow && iX < 4; ++iX )
                    {
                        int nXOff = iX * nBlockXSize;
                        int nYOff = iY * nBlockYSize;
                        if( nXOff >= nXSize || nYOff >= nYSize )
                            continue;
                        int nW = nBlockXSize;
                        int nH = nBlockYSize;
                        if( nXOff + nW > nXSize ) nW = nXSize - nXOff;
                        if( nYOff + nH > nYSize ) nH = nYSize - nYOff;
                        if( nW <= 0 || nH <= 0 )
                            continue;
                        double dfPct = 0.0;
                        CPL_IGNORE_RET_VAL(
                            poBand->GetDataCoverageStatus(
                                nXOff, nYOff, nW, nH, 0, &dfPct));
                    }
                }
            }
        }

        GDALClose(hSrcDS);
    }

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/test.tar");

    return 0;
}