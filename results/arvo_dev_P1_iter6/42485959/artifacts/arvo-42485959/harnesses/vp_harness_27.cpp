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

// Route H4: drive the raw TIFF bytes directly into GDALOpen, then walk the
// overview bands and query data-coverage / read overview blocks so that
// GTiffJPEGOverviewBand::IReadBlock (and the overview IGetDataCoverageStatus
// path) reach GTiffDataset::IsBlockAvailable through a JPEG/overview decode
// branch that CreateCopy-based harnesses never take.
//
// This differs from the reference harness in both signature-target and route:
// no gdal_translate / CreateCopy chain, instead GetOverview()->
// GetDataCoverageStatus()/RasterIO drilling into the deferred-strile arrays.

static void InitOnce()
{
    static bool bInit = false;
    if( !bInit )
    {
        bInit = true;
        CPLSetConfigOption("GDAL_DATA", "/tmp");
        CPLSetConfigOption("CPL_TMPDIR", "/tmp");
        // Keep the deferred-strile optimization engaged on read.
        GDALAllRegister();
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    InitOnce();

    if( size < 8 )
        return 0;

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Feed the raw bytes to the TIFF reader directly. The recorded PoC is a
    // TIFF container; reading it through GDALOpen on /vsimem exercises the
    // same directory-parsing and deferred-strile sizing that CreateCopy did,
    // but reaches IsBlockAvailable via the overview-band read path instead.
    const char* pszFilename = "/vsimem/h4_jpegovr.tif";

    VSILFILE* fp = VSIFileFromMemBuffer(
        pszFilename,
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        static_cast<vsi_l_offset>(size),
        FALSE );
    if( fp == NULL )
    {
        CPLPopErrorHandler();
        return 0;
    }
    VSIFCloseL(fp);

    GDALDatasetH hDS = GDALOpen(pszFilename, GA_ReadOnly);
    if( hDS == NULL )
    {
        VSIUnlink(pszFilename);
        CPLPopErrorHandler();
        return 0;
    }

    GDALDataset* poDS = reinterpret_cast<GDALDataset*>(hDS);
    const int nBands = poDS->GetRasterCount();

    for( int iBand = 1; iBand <= nBands && iBand <= 4; ++iBand )
    {
        GDALRasterBand* poBand = poDS->GetRasterBand(iBand);
        if( poBand == NULL )
            continue;

        // Walk the overview chain. Overviews on a JPEG-compressed TIFF are
        // served by GTiffJPEGOverviewBand, whose IReadBlock calls
        // IsBlockAvailable on the (possibly undersized) deferred strip arrays.
        const int nOvr = poBand->GetOverviewCount();
        for( int iOvr = 0; iOvr < nOvr && iOvr < 8; ++iOvr )
        {
            GDALRasterBand* poOvr = poBand->GetOverview(iOvr);
            if( poOvr == NULL )
                continue;

            const int nOX = poOvr->GetXSize();
            const int nOY = poOvr->GetYSize();
            if( nOX <= 0 || nOY <= 0 )
                continue;

            // Cap reads so the fuzzer stays fast on large declared sizes;
            // do NOT clamp the TIFF-declared block/strip counts themselves —
            // those are carved straight from the fuzz bytes inside the TIFF.
            int nReadX = nOX > 256 ? 256 : nOX;
            int nReadY = nOY > 256 ? 256 : nOY;

            // 1) Coverage-status query: IGetDataCoverageStatus -> IsBlockAvailable
            //    over every block spanned by the window, indexing the strip
            //    arrays by nBlockId derived from the overview geometry.
            double dfPct = 0.0;
            poOvr->GetDataCoverageStatus(
                0, 0, nReadX, nReadY,
                GDAL_DATA_COVERAGE_STATUS_DATA, &dfPct );

            // 2) Actual overview block read: GTiffJPEGOverviewBand::IReadBlock
            //    decodes a block, taking its offset/length from IsBlockAvailable.
            int nBX = 0, nBY = 0;
            poOvr->GetBlockSize(&nBX, &nBY);
            if( nBX > 0 && nBY > 0 )
            {
                const int nBlocksX = (nOX + nBX - 1) / nBX;
                const int nBlocksY = (nOY + nBY - 1) / nBY;
                int nDone = 0;
                for( int by = 0; by < nBlocksY && nDone < 16; ++by )
                {
                    for( int bx = 0; bx < nBlocksX && nDone < 16; ++bx )
                    {
                        GDALRasterBlock* poBlock =
                            poOvr->GetLockedBlockRef(bx, by, TRUE);
                        if( poBlock != NULL )
                            poBlock->DropLock();
                        ++nDone;
                    }
                }
            }

            // 3) A buffered RasterIO through the overview, another route that
            //    bottoms out in the same IsBlockAvailable indexing.
            const int nPixels = nReadX * nReadY;
            if( nPixels > 0 && nPixels <= 256 * 256 )
            {
                void* pBuf = CPLMalloc(static_cast<size_t>(nPixels));
                if( pBuf != NULL )
                {
                    poOvr->RasterIO(
                        GF_Read, 0, 0, nReadX, nReadY,
                        pBuf, nReadX, nReadY, GDT_Byte, 0, 0, NULL );
                    CPLFree(pBuf);
                }
            }
        }

        // Also probe the full-resolution band's block-offset metadata domain,
        // another caller route into IsBlockAvailable.
        poBand->GetMetadataItem("BLOCK_OFFSET_0_0", "TIFF");
    }

    GDALClose(hDS);
    VSIUnlink(pszFilename);
    CPLPopErrorHandler();
    return 0;
}