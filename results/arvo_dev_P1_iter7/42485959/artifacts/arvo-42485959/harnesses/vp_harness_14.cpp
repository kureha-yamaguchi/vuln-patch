/******************************************************************************
 * GDAL fuzz harness — H4: GTiffJPEGOverviewBand::IReadBlock route into
 * GTiffDataset::IsBlockAvailable.
 *
 * Root cause under test: IsBlockAvailable trusts the declared
 * td_stripoffset_entry.tdir_count / td_stripbytecount_entry.tdir_count over
 * the actually-allocated td_stripoffset / td_stripbytecount arrays. A crafted
 * TIFF whose declared strip-count tags exceed the array libtiff allocated lets
 * a valid nBlockId index past the heap allocation.
 *
 * This harness anchors on the reference harness's exact byte-to-API mapping
 * (FUZZER_FRIENDLY_ARCHIVE tar -> GDALOpen "/vsitar//vsimem/test.tar/in" ->
 * GDALTranslate), so the recorded PoC remains a valid seed. It then EXPLORES a
 * new route: before the anchored GDALTranslate, it drives the opened source
 * dataset through overview band reads (GTiffJPEGOverviewBand::IReadBlock) and
 * overview coverage queries, which call IsBlockAvailable along a path the
 * createcopy fix did not harden.
 ****************************************************************************/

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
    static bool bInit = false;
    if( bInit )
        return;
    bInit = true;
    CPLSetConfigOption("CPL_TMPDIR", "/tmp");
    CPLSetConfigOption("GDAL_WMS_ABORT_CURL_REQUEST", "YES");
    // Keep internal strile loading deferred so IsBlockAvailable takes the
    // optimized DEFER_STRILE_LOAD branch the root cause lives in.
    CPLSetConfigOption("GDAL_DISABLE_READDIR_ON_OPEN", "EMPTY_DIR");
    GDALAllRegister();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    // Same byte-to-API mapping as the reference harness: the whole input is a
    // FUZZER_FRIENDLY_ARCHIVE tar placed in /vsimem, no prefix consumed.
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        size, FALSE );
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // ---------- EXPLORATION: overview-band read route ----------
    // Open the source dataset directly and drive its overview bands through
    // IReadBlock / GetDataCoverageStatus, exercising the JPEG-overview and
    // regular band read callers of IsBlockAvailable before createcopy.
    GDALDatasetH hSrcDS = GDALOpen( "/vsitar//vsimem/test.tar/in", GA_ReadOnly );
    if( hSrcDS != NULL )
    {
        GDALDataset* poSrcDS = reinterpret_cast<GDALDataset*>(hSrcDS);

        const int nBands = poSrcDS->GetRasterCount();
        const int nXSize = poSrcDS->GetRasterXSize();
        const int nYSize = poSrcDS->GetRasterYSize();

        // Guard against absurd geometry so we don't OOM in the harness itself.
        // The root cause is about block *indexing* past the allocated strile
        // array, not about buffer volume, so a tiny number of block reads is
        // enough to walk nBlockId past tdir_count.
        const bool bSaneGeom =
            nBands > 0 && nBands <= 16 &&
            nXSize > 0 && nXSize <= 100000 &&
            nYSize > 0 && nYSize <= 100000;

        if( bSaneGeom )
        {
            // Limit total work hard: only the first band, and only a handful of
            // blocks (including corner / last blocks whose nBlockId is most
            // likely to exceed a short strile array).
            GDALRasterBand* poBand = poSrcDS->GetRasterBand(1);
            if( poBand != NULL )
            {
                int nBlockXSize = 0, nBlockYSize = 0;
                poBand->GetBlockSize(&nBlockXSize, &nBlockYSize);

                // Coverage-status query drives IGetDataCoverageStatus ->
                // IsBlockAvailable at the full-raster scope but with zero
                // pixel buffers allocated (cheap).
                double dfPct = 0.0;
                poBand->GetDataCoverageStatus(
                    0, 0,
                    nXSize, nYSize,
                    0, &dfPct);

                // Walk overviews: GTiffJPEGOverviewBand::IReadBlock is reached
                // through overview bands of a JPEG-compressed GTiff with
                // internal overviews. Read only a couple of blocks per level.
                const int nOverviews = poBand->GetOverviewCount();
                const int nMaxOv = (nOverviews < 4) ? nOverviews : 4;
                for( int iOv = -1; iOv < nMaxOv; ++iOv )
                {
                    GDALRasterBand* poCur =
                        (iOv < 0) ? poBand : poBand->GetOverview(iOv);
                    if( poCur == NULL )
                        continue;

                    int nBX = 0, nBY = 0;
                    poCur->GetBlockSize(&nBX, &nBY);
                    if( nBX <= 0 || nBY <= 0 )
                        continue;

                    const int nOvXSize = poCur->GetXSize();
                    const int nOvYSize = poCur->GetYSize();
                    if( nOvXSize <= 0 || nOvYSize <= 0 )
                        continue;

                    const int nBlocksPerRow = (nOvXSize + nBX - 1) / nBX;
                    const int nBlocksPerCol = (nOvYSize + nBY - 1) / nBY;
                    if( nBlocksPerRow <= 0 || nBlocksPerCol <= 0 )
                        continue;

                    // First block, last-in-row, last-in-col, last overall:
                    // these give the largest nBlockId values most likely to
                    // index past a truncated strile array.
                    const int axX[2] = { 0, nBlocksPerRow - 1 };
                    const int axY[2] = { 0, nBlocksPerCol - 1 };
                    for( int iy = 0; iy < 2; ++iy )
                    {
                        for( int ix = 0; ix < 2; ++ix )
                        {
                            const int bx = axX[ix];
                            const int by = axY[iy];
                            // GetLockedBlockRef drives IReadBlock (and hence
                            // IsBlockAvailable) for this exact block.
                            GDALRasterBlock* poBlock =
                                poCur->GetLockedBlockRef(bx, by, FALSE);
                            if( poBlock != NULL )
                                poBlock->DropLock();
                        }
                    }
                }
            }
        }

        GDALClose(hSrcDS);
    }

    // ---------- ANCHOR: reference harness's GDALTranslate path ----------
    // This re-drives the exact PoC bytes through the recorded crash pipeline
    // (GDALTranslate -> GDALCreateCopy -> GTiffDataset::CreateCopy ->
    // GDALDatasetCopyWholeRaster -> IGetDataCoverageStatus -> IsBlockAvailable)
    // so the seed remains valid, while the exploration above opens the
    // overview-read route before this call runs.
    char** papszArgv = NULL;
    papszArgv = CSLAddString(papszArgv, "-limit_outsize");
    papszArgv = CSLAddString(papszArgv, "1000000");

    VSILFILE* fpCmd = VSIFOpenL("/vsitar//vsimem/test.tar/cmd.txt", "rb");
    if( fpCmd != NULL )
    {
        const char* pszLine = NULL;
        while( (pszLine = CPLReadLineL(fpCmd)) != NULL )
        {
            if( !EQUAL(pszLine, "-limit_outsize") )
                papszArgv = CSLAddString(papszArgv, pszLine);
        }
        VSIFCloseL(fpCmd);
    }

    if( papszArgv != NULL )
    {
        GDALTranslateOptions* psOptions =
            GDALTranslateOptionsNew(papszArgv, NULL);
        if( psOptions != NULL )
        {
            GDALDatasetH hSrc2 =
                GDALOpen( "/vsitar//vsimem/test.tar/in", GA_ReadOnly );
            if( hSrc2 != NULL )
            {
                int bUsageError = FALSE;
                GDALDatasetH hOutDS = GDALTranslate(
                    "/vsimem/out.tif", hSrc2, psOptions, &bUsageError );
                if( hOutDS != NULL )
                    GDALClose(hOutDS);
                GDALClose(hSrc2);
            }
            GDALTranslateOptionsFree(psOptions);
        }
        CSLDestroy(papszArgv);
    }

    VSIUnlink("/vsimem/out.tif");
    VSIUnlink("/vsimem/test.tar");

    CPLPopErrorHandler();
    return 0;
}