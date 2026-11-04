/******************************************************************************
 * GDAL fuzz harness — H4 sibling-bug probe for the IsBlockAvailable
 * strile-array / tdir_count mismatch root cause.
 *
 * Anchor: keep the reference gdal_translate_fuzzer byte-to-API mapping exactly
 *         (whole buffer -> /vsimem/test.tar, cmd.txt -> translate args,
 *          "in" -> source dataset, then GDALTranslate), so the recorded PoC
 *          remains a valid first seed and reproduces the known crash.
 *
 * Explore: BEFORE the anchored GDALTranslate call, open the same source TIFF
 *          directly and drive GTiffJPEGOverviewBand::IReadBlock via the
 *          overview band read path (GDALReadBlock on overview bands), a caller
 *          of IsBlockAvailable that no accepted harness reaches. This exercises
 *          the JPEG-overview route (H4) into the same unchecked
 *          count-vs-allocation assumption.
 *
 * Resource discipline (previous attempts OOM'd): a tiny raster-byte cache,
 *          hard clamps on dataset/block dimensions, and reading at most a
 *          couple of blocks per band/overview so no large transient buffer or
 *          per-input accumulation can occur. Everything opened here is closed
 *          here; the anchored translate path owns nothing from this phase.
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
    // Keep per-input memory tiny so our exploration pass cannot OOM.
    CPLSetConfigOption("GDAL_CACHEMAX", "8");
    GDALAllRegister();
    return 0;
}

// Drive the overview band read path into IsBlockAvailable without allowing a
// single block read to allocate a large buffer. We cap dimensions hard and
// only probe a couple of blocks.
static void ExploreOverviewReads(const char* pszSrcName)
{
    GDALDatasetH hDS = GDALOpen(pszSrcName, GA_ReadOnly);
    if( hDS == nullptr )
        return;

    const int nBands = GDALGetRasterCount(hDS);
    const int nXS = GDALGetRasterXSize(hDS);
    const int nYS = GDALGetRasterYSize(hDS);

    // Refuse absurd geometry: this phase must stay cheap. The anchored
    // GDALTranslate path (with -limit_outsize) still runs regardless.
    if( nBands <= 0 || nBands > 8 ||
        nXS <= 0 || nYS <= 0 ||
        nXS > 100000 || nYS > 100000 )
    {
        GDALClose(hDS);
        return;
    }

    const int nMaxBands = (nBands > 4) ? 4 : nBands;

    for( int iBand = 1; iBand <= nMaxBands; ++iBand )
    {
        GDALRasterBandH hBand = GDALGetRasterBand(hDS, iBand);
        if( hBand == nullptr )
            continue;

        // Enumerate overview bands — this is the GTiffJPEGOverviewBand route
        // when the source is a JPEG-compressed TIFF with internal overviews.
        const int nOvr = GDALGetOverviewCount(hBand);
        const int nMaxOvr = (nOvr > 6) ? 6 : nOvr;

        for( int iOvr = 0; iOvr < nMaxOvr; ++iOvr )
        {
            GDALRasterBandH hOvrBand = GDALGetOverview(hBand, iOvr);
            if( hOvrBand == nullptr )
                continue;

            int nBX = 0, nBY = 0;
            GDALGetBlockSize(hOvrBand, &nBX, &nBY);
            if( nBX <= 0 || nBY <= 0 )
                continue;
            // Clamp the allocation performed by ReadBlock. If the declared
            // block is enormous, do not let it allocate a huge buffer here;
            // IsBlockAvailable is consulted before the big I/O anyway for the
            // first blocks, and the overflow is an 8-byte over-read, not a
            // large alloc.
            const long long nBlockBytes =
                static_cast<long long>(nBX) * static_cast<long long>(nBY);
            if( nBlockBytes > (4LL * 1024LL * 1024LL) )
                continue;

            const int nOvrXS = GDALGetRasterBandXSize(hOvrBand);
            const int nOvrYS = GDALGetRasterBandYSize(hOvrBand);
            if( nOvrXS <= 0 || nOvrYS <= 0 )
                continue;

            const int nBlocksX = (nOvrXS + nBX - 1) / nBX;
            const int nBlocksY = (nOvrYS + nBY - 1) / nBY;
            if( nBlocksX <= 0 || nBlocksY <= 0 )
                continue;

            void* pBuf = VSIMalloc(static_cast<size_t>(nBlockBytes) * 8);
            if( pBuf == nullptr )
                continue;

            // Only a couple of blocks: first, and one near the far corner,
            // where a declared-count-vs-allocated-size mismatch bites.
            // GDALReadBlock -> GTiffJPEGOverviewBand::IReadBlock ->
            // IsBlockAvailable along the exact H4 route.
            GDALReadBlock(hOvrBand, 0, 0, pBuf);
            GDALReadBlock(hOvrBand, nBlocksX - 1, nBlocksY - 1, pBuf);

            VSIFree(pBuf);
        }

        // Also probe the full-resolution band's coverage status, another
        // IsBlockAvailable caller, cheaply (a single small window).
        int nBX = 0, nBY = 0;
        GDALGetBlockSize(hBand, &nBX, &nBY);
        if( nBX > 0 && nBY > 0 )
        {
            const int w = (nXS < nBX) ? nXS : nBX;
            const int h = (nYS < nBY) ? nYS : nBY;
            if( w > 0 && h > 0 )
            {
                double dfPct = 0.0;
                GDALGetDataCoverageStatus(hBand, 0, 0, w, h, 0, &dfPct);
            }
        }
    }

    GDALClose(hDS);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // ---- Anchor: identical byte-to-API mapping as the reference harness ----
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        size, FALSE );
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // ---- Explore: drive the JPEG-overview read route into IsBlockAvailable
    //      BEFORE the anchored translate, so on the FIXED build (where the
    //      known crash is gone) the fuzzer still gets to explore this route.
    ExploreOverviewReads("/vsitar//vsimem/test.tar/in");

    // ---- Anchor: the reference translate path (reproduces known crash) ----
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
        if( psOptions )
        {
            GDALDatasetH hSrcDS =
                GDALOpen("/vsitar//vsimem/test.tar/in", GA_ReadOnly);
            if( hSrcDS != NULL )
            {
                GDALDatasetH hOutDS = GDALTranslate(
                    "/vsimem/out.tif", hSrcDS, psOptions, NULL);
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