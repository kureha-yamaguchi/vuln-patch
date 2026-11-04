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

extern "C" int LLVMFuzzerInitialize(int* argc, char*** argv);
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerInitialize(int* /*argc*/, char*** argv)
{
    const char* exe_path = (*argv)[0];
    CPLSetConfigOption("GDAL_DATA", CPLGetPath(exe_path));
    CPLSetConfigOption("CPL_TMPDIR", "/tmp");
    CPLSetConfigOption("DISABLE_OPEN_REAL_NETCDF_FILES", "YES");
    CPLSetConfigOption("GDAL_PDF_RENDERING_OPTIONS", "RASTER,VECTOR");
    CPLSetConfigOption("GDAL_WMS_ABORT_CURL_REQUEST", "YES");
    // Keep the libtiff strile cache small / allocations bounded.
    CPLSetConfigOption("GDAL_CACHEMAX", "16");
    GDALAllRegister();
    return 0;
}

// Bounded exploration into GTiffJPEGOverviewBand::IReadBlock -> IsBlockAvailable.
// The JPEG-overview band read path is a distinct caller of IsBlockAvailable
// reached only for JPEG-compressed GTiffs that expose overviews; it shares the
// same tdir_count-vs-actual-allocation assumption that the PoC exercises via the
// coverage-status path. We drive the *source* dataset (the PoC's crafted GTiff)
// through its overview bands' block reads before the anchored GDALTranslate, so
// on the fixed build the fuzzer gets to explore this route too.
static void ExploreOverviewReads(GDALDatasetH hSrcDS)
{
    if( hSrcDS == NULL )
        return;

    GDALDataset* poDS = reinterpret_cast<GDALDataset*>(hSrcDS);

    const int nBands = poDS->GetRasterCount();
    if( nBands <= 0 )
        return;

    // Only touch band 1 and its overviews to keep per-input work tiny.
    GDALRasterBand* poBand = poDS->GetRasterBand(1);
    if( poBand == NULL )
        return;

    const int nOvr = poBand->GetOverviewCount();
    // Cap number of overviews we probe.
    const int nMaxOvr = (nOvr > 8) ? 8 : nOvr;

    for( int i = 0; i < nMaxOvr; ++i )
    {
        GDALRasterBand* poOvr = poBand->GetOverview(i);
        if( poOvr == NULL )
            continue;

        int nBXSize = 0, nBYSize = 0;
        poOvr->GetBlockSize(&nBXSize, &nBYSize);
        if( nBXSize <= 0 || nBYSize <= 0 )
            continue;

        // Reject pathologically large block geometry so our own ReadBlock
        // does not allocate huge buffers (harness-induced OOM guard).
        const double dfBlockPixels =
            static_cast<double>(nBXSize) * static_cast<double>(nBYSize);
        if( dfBlockPixels > 4.0 * 1024.0 * 1024.0 )
            continue;

        const int nXSize = poOvr->GetXSize();
        const int nYSize = poOvr->GetYSize();
        if( nXSize <= 0 || nYSize <= 0 )
            continue;

        const int nBlocksPerRow = (nXSize + nBXSize - 1) / nBXSize;
        const int nBlocksPerCol = (nYSize + nBYSize - 1) / nBYSize;
        if( nBlocksPerRow <= 0 || nBlocksPerCol <= 0 )
            continue;

        // Probe only a handful of blocks (corners-ish), via the cached
        // block mechanism so we don't accumulate our own allocations.
        // GetLockedBlockRef -> IReadBlock -> IsBlockAvailable.
        const int nBXToTry[2] = { 0, nBlocksPerRow - 1 };
        const int nBYToTry[2] = { 0, nBlocksPerCol - 1 };

        int nProbed = 0;
        for( int bx = 0; bx < 2 && nProbed < 4; ++bx )
        {
            for( int by = 0; by < 2 && nProbed < 4; ++by )
            {
                GDALRasterBlock* poBlock =
                    poOvr->GetLockedBlockRef(nBXToTry[bx], nBYToTry[by], TRUE);
                if( poBlock != NULL )
                    poBlock->DropLock();
                ++nProbed;
            }
        }

        // Also route through the coverage status helper (a sibling IsBlockAvailable
        // caller) on a tiny window, so the overview's block availability check is
        // exercised without large IO.
        const int nQX = (nXSize > nBXSize) ? nBXSize : nXSize;
        const int nQY = (nYSize > nBYSize) ? nBYSize : nYSize;
        if( nQX > 0 && nQY > 0 )
        {
            poOvr->GetDataCoverageStatus(0, 0, nQX, nQY, 0, NULL);
        }
    }

    // Also probe the base band's own block-availability without full read of the
    // whole raster: coverage status on a single block-sized window drives
    // IGetDataCoverageStatus -> IsBlockAvailable, the PoC's own helper, but
    // without materialising a translate output.
    int nBX = 0, nBY = 0;
    poBand->GetBlockSize(&nBX, &nBY);
    if( nBX > 0 && nBY > 0 )
    {
        const double dfBP = static_cast<double>(nBX) * static_cast<double>(nBY);
        if( dfBP <= 4.0 * 1024.0 * 1024.0 )
        {
            const int nXS = poBand->GetXSize();
            const int nYS = poBand->GetYSize();
            const int qx = (nXS > nBX) ? nBX : nXS;
            const int qy = (nYS > nBY) ? nBY : nYS;
            if( qx > 0 && qy > 0 )
                poBand->GetDataCoverageStatus(0, 0, qx, qy, 0, NULL);
        }
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // --- Keep the reference harness's byte-to-API mapping VERBATIM so the
    //     recorded PoC remains a valid seed. ---
    VSILFILE* fp = VSIFileFromMemBuffer( "/vsimem/test.tar",
            reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)), size, FALSE );
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    char** papszArgv = NULL;
    papszArgv = CSLAddString(papszArgv, "-limit_outsize");
    papszArgv = CSLAddString(papszArgv, "1000000");

    fp = VSIFOpenL("/vsitar//vsimem/test.tar/cmd.txt", "rb");
    if( fp != NULL )
    {
        const char* pszLine = NULL;
        while( (pszLine = CPLReadLineL(fp)) != NULL )
        {
            if( !EQUAL(pszLine, "-limit_outsize") )
                papszArgv = CSLAddString(papszArgv, pszLine);
        }
        VSIFCloseL(fp);
    }

    if( papszArgv != NULL )
    {
        GDALTranslateOptions* psOptions =
            GDALTranslateOptionsNew(papszArgv, NULL);
        if( psOptions )
        {
            GDALDatasetH hSrcDS =
                GDALOpen( "/vsitar//vsimem/test.tar/in", GA_ReadOnly );
            if( hSrcDS != NULL )
            {
                // --- EXPLORE: drive the same parsed GTiff source through the
                //     JPEG-overview band read path (and sibling coverage helper)
                //     BEFORE the anchored translate, so the overview-band
                //     IsBlockAvailable route is exercised on the fixed build. ---
                ExploreOverviewReads(hSrcDS);

                // --- ANCHOR: the PoC's own path (CreateCopy ->
                //     GDALDatasetCopyWholeRaster -> IGetDataCoverageStatus ->
                //     IsBlockAvailable). ---
                GDALDatasetH hOutDS = GDALTranslate(
                    "/vsimem/out.tif", hSrcDS, psOptions, NULL );
                if( hOutDS != NULL )
                    GDALClose(hOutDS);

                GDALClose(hSrcDS);
            }
            GDALTranslateOptionsFree(psOptions);
        }
        CSLDestroy(papszArgv);
    }

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/out.tif");
    VSIUnlink("/vsimem/test.tar");

    return 0;
}