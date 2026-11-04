/******************************************************************************
 * H4 harness: drive the GTiff JPEG-overview band read path into
 * GTiffDataset::IsBlockAvailable, alongside the recorded CreateCopy/
 * GDALTranslate anchor.
 *
 * The recorded PoC is a FUZZER_FRIENDLY_ARCHIVE containing a "cmd.txt" and
 * an "in" GTiff whose declared StripOffsets/StripByteCounts tdir_count
 * exceeds the actually-allocated strile arrays. We keep the reference
 * harness's byte-to-API mapping EXACTLY (the whole buffer is a tar in
 * /vsimem, translated via GDALTranslate), so the PoC remains a valid seed
 * and reproduces the anchored crash.
 *
 * We ALSO open the same crafted GTiff source directly and walk its overview
 * bands, calling GetDataCoverageStatus / ReadBlock on each overview level.
 * For a JPEG-compressed GTiff with internal overviews this drives
 * GTiffJPEGOverviewBand::IReadBlock -> IsBlockAvailable, a caller of the
 * vulnerable routine that the CreateCopy path never touches.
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
    if( !bInit )
    {
        CPLSetConfigOption("CPL_TMPDIR", "/tmp");
        CPLSetConfigOption("GDAL_WMS_ABORT_CURL_REQUEST", "YES");
        // Keep per-input allocations bounded so the fuzzer does not OOM
        // from the extra overview iteration we add.
        CPLSetConfigOption("GDAL_CACHEMAX", "16");
        GDALAllRegister();
        bInit = true;
    }
}

// Explore the overview-band read path on a GTiff source that libtiff opened.
// This reaches GTiffJPEGOverviewBand::IReadBlock (for JPEG+overview files)
// and GTiffRasterBand::IReadBlock / IGetDataCoverageStatus in general, all
// of which call GTiffDataset::IsBlockAvailable with an nBlockId derived from
// block geometry -- the same assumption the PoC violates.
static void ExploreOverviewReads(GDALDatasetH hDS)
{
    if( hDS == nullptr )
        return;

    GDALDataset* poDS = reinterpret_cast<GDALDataset*>(hDS);
    const int nBands = poDS->GetRasterCount();
    if( nBands <= 0 )
        return;

    // Limit how much raster we traverse to keep executions fast and avoid
    // runaway allocation on huge declared dimensions.
    const int kMaxBands    = 4;
    const int kMaxBlocks   = 64;

    const int nBandsToWalk = (nBands < kMaxBands) ? nBands : kMaxBands;

    for( int iBand = 1; iBand <= nBandsToWalk; ++iBand )
    {
        GDALRasterBand* poBand = poDS->GetRasterBand(iBand);
        if( poBand == nullptr )
            continue;

        const int nOvr = poBand->GetOverviewCount();

        // Walk the band itself plus each overview level. The overview levels
        // on a JPEG-compressed GTiff are GTiffJPEGOverviewBand objects whose
        // IReadBlock calls IsBlockAvailable.
        for( int iOvr = -1; iOvr < nOvr; ++iOvr )
        {
            GDALRasterBand* poWork =
                (iOvr < 0) ? poBand : poBand->GetOverview(iOvr);
            if( poWork == nullptr )
                continue;

            const int nXSize = poWork->GetXSize();
            const int nYSize = poWork->GetYSize();
            if( nXSize <= 0 || nYSize <= 0 )
                continue;

            int nBXSize = 0, nBYSize = 0;
            poWork->GetBlockSize(&nBXSize, &nBYSize);
            if( nBXSize <= 0 || nBYSize <= 0 )
                continue;

            const int nXBlocks = (nXSize + nBXSize - 1) / nBXSize;
            const int nYBlocks = (nYSize + nBYSize - 1) / nBYSize;

            // Coverage-status query: drives IGetDataCoverageStatus ->
            // IsBlockAvailable without materialising pixel buffers.
            {
                double dfPct = 0.0;
                int nClampX = (nXSize < 4096) ? nXSize : 4096;
                int nClampY = (nYSize < 4096) ? nYSize : 4096;
                poWork->GetDataCoverageStatus(0, 0, nClampX, nClampY,
                                              0, &dfPct);
            }

            // Block reads: drives IReadBlock (JPEG overview / odd-bits /
            // generic) -> IsBlockAvailable. Use GetLockedBlockRef so we
            // never own a pixel buffer we must free; DropLock returns it.
            int nDone = 0;
            for( int iY = 0; iY < nYBlocks && nDone < kMaxBlocks; ++iY )
            {
                for( int iX = 0; iX < nXBlocks && nDone < kMaxBlocks; ++iX )
                {
                    GDALRasterBlock* poBlock =
                        poWork->GetLockedBlockRef(iX, iY, FALSE);
                    if( poBlock != nullptr )
                        poBlock->DropLock();
                    ++nDone;
                }
            }
        }
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    // ---- Anchor: EXACT reference byte-to-API mapping ----------------------
    // The whole input is a FUZZER_FRIENDLY_ARCHIVE placed at /vsimem/test.tar,
    // then translated. This keeps the recorded PoC a valid crashing seed.
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)), size, FALSE);
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    char** papszArgv = nullptr;
    papszArgv = CSLAddString(papszArgv, "-limit_outsize");
    papszArgv = CSLAddString(papszArgv, "1000000");

    fp = VSIFOpenL("/vsitar//vsimem/test.tar/cmd.txt", "rb");
    if( fp != nullptr )
    {
        const char* pszLine = nullptr;
        while( (pszLine = CPLReadLineL(fp)) != nullptr )
        {
            if( !EQUAL(pszLine, "-limit_outsize") )
                papszArgv = CSLAddString(papszArgv, pszLine);
        }
        VSIFCloseL(fp);
    }

    // ---- New route: open the crafted GTiff source directly and walk its
    // overview / block read paths (GTiffJPEGOverviewBand::IReadBlock etc.)
    // BEFORE the anchored translate, so on the fixed build this route still
    // runs and the fuzzer can explore from here.
    {
        GDALDatasetH hSrcDS =
            GDALOpen("/vsitar//vsimem/test.tar/in", GA_ReadOnly);
        if( hSrcDS != nullptr )
        {
            ExploreOverviewReads(hSrcDS);
            GDALClose(hSrcDS);
        }
    }

    // ---- Anchor call: the recorded PoC's own path (CreateCopy whole-raster).
    if( papszArgv != nullptr )
    {
        GDALTranslateOptions* psOptions =
            GDALTranslateOptionsNew(papszArgv, nullptr);
        if( psOptions != nullptr )
        {
            GDALDatasetH hSrcDS =
                GDALOpen("/vsitar//vsimem/test.tar/in", GA_ReadOnly);
            if( hSrcDS != nullptr )
            {
                int bUsageError = FALSE;
                GDALDatasetH hOutDS = GDALTranslate("/vsimem/out.tif",
                                                    hSrcDS, psOptions,
                                                    &bUsageError);
                if( hOutDS != nullptr )
                    GDALClose(hOutDS);
                GDALClose(hSrcDS);
            }
            GDALTranslateOptionsFree(psOptions);
        }
    }

    CSLDestroy(papszArgv);
    CPLPopErrorHandler();

    VSIUnlink("/vsimem/out.tif");
    VSIUnlink("/vsimem/test.tar");

    return 0;
}