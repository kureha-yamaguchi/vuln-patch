/******************************************************************************
 * H4 harness: GTiffJPEGOverviewBand::IReadBlock -> IsBlockAvailable
 *
 * Anchor: keep the reference gdal_translate_fuzzer byte-to-API mapping exactly
 * (bytes -> /vsimem/test.tar, read cmd.txt options from the tar, GDALTranslate
 * on /vsitar//vsimem/test.tar/in). This reproduces the recorded PoC crash via
 * the GDALTranslate/CreateCopy/GDALDatasetCopyWholeRaster path.
 *
 * Exploration (new route, run BEFORE the anchored translate so it is real work
 * on the fixed build): open the source dataset read-only and drive the overview
 * band read path -- GetOverview()->GDALReadBlock on overview bands -- which
 * reaches GTiffJPEGOverviewBand::IReadBlock for JPEG-compressed GTiffs with
 * internal overviews, a caller of IsBlockAvailable not reached by any accepted
 * harness. Block reads are strictly bounded (block byte size capped) so the
 * harness never causes its own OOM.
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
    // Keep the raster block cache small so the exploration pass cannot
    // accumulate large amounts of memory.
    CPLSetConfigOption("GDAL_CACHEMAX", "8");
    GDALAllRegister();
    return 0;
}

// Hard cap on bytes read per block in the exploration pass: do not let
// crafted huge block dimensions force big transient allocations.
static const int kMaxBlockBytes = 4 * 1024 * 1024; // 4 MB

// Drive the overview band read path of the source dataset. This is the new
// route: GetOverview() -> ReadBlock reaches GTiffJPEGOverviewBand::IReadBlock
// (for JPEG GTiffs with overviews) and other GTiff IReadBlock callers, all of
// which call IsBlockAvailable. Every read is strictly size-bounded.
static void ExploreOverviewReads(GDALDatasetH hDS)
{
    if( hDS == NULL )
        return;

    const int nBands = GDALGetRasterCount(hDS);
    if( nBands <= 0 )
        return;

    // Limit how many bands we probe to keep per-input work small.
    const int nBandsToProbe = (nBands > 4) ? 4 : nBands;

    for( int iBand = 1; iBand <= nBandsToProbe; ++iBand )
    {
        GDALRasterBandH hBand = GDALGetRasterBand(hDS, iBand);
        if( hBand == NULL )
            continue;

        const int nOvrCount = GDALGetOverviewCount(hBand);
        // Probe at most a few overviews, plus the base band (iOvr == -1).
        const int nOvrToProbe = (nOvrCount > 4) ? 4 : nOvrCount;

        for( int iOvr = -1; iOvr < nOvrToProbe; ++iOvr )
        {
            GDALRasterBandH hRB =
                (iOvr < 0) ? hBand : GDALGetOverview(hBand, iOvr);
            if( hRB == NULL )
                continue;

            int nBXSize = 0, nBYSize = 0;
            GDALGetBlockSize(hRB, &nBXSize, &nBYSize);
            if( nBXSize <= 0 || nBYSize <= 0 )
                continue;

            GDALDataType eDT = GDALGetRasterDataType(hRB);
            const int nDTSize = GDALGetDataTypeSizeBytes(eDT);
            if( nDTSize <= 0 )
                continue;

            // Bound block size: skip blocks that would require a big buffer.
            const double dfBytes =
                static_cast<double>(nBXSize) * nBYSize * nDTSize;
            if( dfBytes > static_cast<double>(kMaxBlockBytes) )
                continue;

            const size_t nBufBytes =
                static_cast<size_t>(nBXSize) *
                static_cast<size_t>(nBYSize) *
                static_cast<size_t>(nDTSize);

            void* pBuf = VSIMalloc(nBufBytes);
            if( pBuf == NULL )
                continue;

            // Read only the first block (block 0,0): this is sufficient to
            // drive IReadBlock -> IsBlockAvailable with nBlockId derived from
            // the (possibly crafted) block geometry. GDALReadBlock returns
            // the error through the normal API; we ignore it.
            (void)GDALReadBlock(hRB, 0, 0, pBuf);

            VSIFree(pBuf);
        }
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // ---- Anchor: identical byte-to-API mapping as the reference harness ----
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)), size, FALSE );
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    char** papszArgv = NULL;

    // Prevent generating too big output raster. Set first so it cannot be
    // overridden by fuzzed arguments.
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
                // ---- New route: drive the overview band read path first ----
                // This reaches GTiffJPEGOverviewBand::IReadBlock (and sibling
                // GTiff IReadBlock callers) -> IsBlockAvailable, which no
                // accepted harness exercises. Work is strictly size-bounded so
                // it cannot cause a harness-level OOM. On the fixed build this
                // whole pass runs and the fuzzer explores from here.
                ExploreOverviewReads(hSrcDS);

                // ---- Anchor call: reproduce the known copy/coverage path ----
                int bUsageError = FALSE;
                GDALDatasetH hOutDS = GDALTranslate(
                    "/vsimem/out.tif", hSrcDS, psOptions, &bUsageError );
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