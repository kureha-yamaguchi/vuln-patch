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
        // We want the deferred-strile load path and internal libtiff behavior.
        GDALAllRegister();
        bInit = true;
    }
}

// Drive GTiffJPEGOverviewBand::IReadBlock (H5): open a JPEG-compressed TIFF
// (ideally with internal overviews) directly and read overview-band blocks,
// so the overview IReadBlock reaches GTiffDataset::IsBlockAvailable with a
// block id derived from the overview coordinates and the deferred-strile
// (possibly short) strip arrays.
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    if( size < 16 )
        return 0;

    // The fuzzer owns the full TIFF image. We just hand the raw bytes to GDAL
    // through /vsimem so that GDAL's GTiff driver (with internal libtiff and
    // DEFER_STRILE_LOAD) parses the StripOffsets/StripByteCount tags, the
    // JPEG compression tag, JpegTables, and any overview IFDs exactly as the
    // library does. The fuzzer discovers the tag type/count combinations
    // (TIFF_SHORT/LONG/LONG8 + oversized tdir_count) that violate the
    // IsBlockAvailable assumption.
    //
    // We copy the input into a mutable buffer owned by VSI so GDAL can treat
    // it as a real file.
    const char* pszFilename = "/vsimem/h5_jpeg_ovr.tif";

    GByte* pabyCopy = static_cast<GByte*>(VSIMalloc(size));
    if( pabyCopy == nullptr )
        return 0;
    memcpy(pabyCopy, data, size);

    // Give ownership of the buffer to the mem file (bTakeOwnership = TRUE).
    VSILFILE* fp = VSIFileFromMemBuffer(pszFilename, pabyCopy,
                                        static_cast<vsi_l_offset>(size), TRUE);
    if( fp == nullptr )
    {
        VSIFree(pabyCopy);
        return 0;
    }
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Open directly as read-only so the DEFER_STRILE_LOAD path in IsBlockAvailable
    // is taken (eAccess == GA_ReadOnly).
    GDALDatasetH hDS = GDALOpenEx(pszFilename, GDAL_OF_RASTER | GDAL_OF_READONLY,
                                  nullptr, nullptr, nullptr);
    if( hDS == nullptr )
    {
        CPLPopErrorHandler();
        VSIUnlink(pszFilename);
        return 0;
    }

    GDALDataset* poDS = GDALDataset::FromHandle(hDS);

    const int nBands = poDS->GetRasterCount();
    for( int iBand = 1; iBand <= nBands && iBand <= 4; ++iBand )
    {
        GDALRasterBand* poBand = poDS->GetRasterBand(iBand);
        if( poBand == nullptr )
            continue;

        // ---- Route 1: read overview bands directly ----
        // This reaches GTiffJPEGOverviewBand::IReadBlock (for JPEG datasets
        // with internal overviews) which calls IsBlockAvailable with a block
        // id derived from overview coordinates and the deferred strip arrays.
        const int nOverviews = poBand->GetOverviewCount();
        for( int iOvr = 0; iOvr < nOverviews && iOvr < 8; ++iOvr )
        {
            GDALRasterBand* poOvr = poBand->GetOverview(iOvr);
            if( poOvr == nullptr )
                continue;

            int nBXSize = 0, nBYSize = 0;
            poOvr->GetBlockSize(&nBXSize, &nBYSize);
            if( nBXSize <= 0 || nBYSize <= 0 )
                continue;

            const int nBlocksX = (poOvr->GetXSize() + nBXSize - 1) / nBXSize;
            const int nBlocksY = (poOvr->GetYSize() + nBYSize - 1) / nBYSize;

            // Iterate a bounded number of blocks so each exec stays fast, but
            // enough to reach high block ids that exceed a short strip array.
            const int nMaxBlocks = 64;
            int nDone = 0;
            for( int by = 0; by < nBlocksY && nDone < nMaxBlocks; ++by )
            {
                for( int bx = 0; bx < nBlocksX && nDone < nMaxBlocks; ++bx )
                {
                    GDALRasterBlock* poBlock =
                        poOvr->GetLockedBlockRef(bx, by, FALSE);
                    if( poBlock != nullptr )
                        poBlock->DropLock();
                    ++nDone;
                }
            }

            // Also exercise GetDataCoverageStatus on the overview band, which
            // drives IGetDataCoverageStatus -> IsBlockAvailable across a range
            // of block ids (another route into the same helper).
            double dfPct = 0.0;
            poOvr->GetDataCoverageStatus(0, 0, poOvr->GetXSize(),
                                         poOvr->GetYSize(), 0, &dfPct);
        }

        // ---- Route 2: full-res band GetDataCoverageStatus over the whole
        // raster, which iterates block ids up to nBlocksPerRow*nBlocks and
        // passes each to IsBlockAvailable. ----
        double dfFullPct = 0.0;
        poBand->GetDataCoverageStatus(0, 0, poBand->GetXSize(),
                                      poBand->GetYSize(), 0, &dfFullPct);
    }

    GDALClose(hDS);

    CPLPopErrorHandler();
    VSIUnlink(pszFilename);

    return 0;
}