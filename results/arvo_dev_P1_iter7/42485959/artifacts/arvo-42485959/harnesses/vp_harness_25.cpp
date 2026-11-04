/******************************************************************************
 * GDAL translate fuzzer — H4 variant harness.
 *
 * Root cause under study: GTiffDataset::IsBlockAvailable trusts the declared
 * StripOffsets/StripByteCounts tdir_count over the actually-allocated strile
 * array size, letting a valid nBlockId index past the heap allocation.
 *
 * H4 route: reach IsBlockAvailable through the JPEG-overview band read path
 * (GTiffJPEGOverviewBand::IReadBlock) in addition to the anchored
 * GDALTranslate/CreateCopy coverage path.  To stay inside the region without
 * triggering a harness-caused OOM, we:
 *   - keep the reference harness's byte-to-API mapping EXACTLY (the PoC is a
 *     FUZZER_FRIENDLY_ARCHIVE tar fed via /vsimem/test.tar, cmd.txt options,
 *     "in" member opened and translated);
 *   - cap the in-memory raster-cache so block reads cannot run away;
 *   - probe only a strictly bounded number of overview blocks, reading into a
 *     FIXED small stack buffer via GDALRasterIO with a 1x1 window, which forces
 *     IsBlockAvailable-style offset lookups without allocating per-block image
 *     buffers.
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
    // Keep raster cache tiny so any block decode cannot balloon memory.
    CPLSetConfigOption("GDAL_CACHEMAX", "8");
    GDALAllRegister();
    return 0;
}

// Bounded exploration of overview bands.  This is the NEW route into the
// region: GTiffJPEGOverviewBand::IReadBlock (and the ordinary overview read
// path) reaches GTiffDataset::IsBlockAvailable.  We only issue tiny 1x1
// GDALRasterIO reads so no large per-block allocation happens here; the
// library still has to resolve the strile offset/size for the covering block,
// which is exactly the assumption we want to stress.
static void ExploreOverviews(GDALDatasetH hDS)
{
    if( hDS == NULL )
        return;

    const int nBands = GDALGetRasterCount(hDS);
    if( nBands <= 0 )
        return;

    const int nBandsToProbe = (nBands < 2) ? nBands : 2;

    for( int iBand = 1; iBand <= nBandsToProbe; ++iBand )
    {
        GDALRasterBandH hBand = GDALGetRasterBand(hDS, iBand);
        if( hBand == NULL )
            continue;

        // First, exercise the full-resolution coverage query path (anchor
        // region) with a bounded window so it stays cheap.
        {
            int nXSize = GDALGetRasterBandXSize(hBand);
            int nYSize = GDALGetRasterBandYSize(hBand);
            if( nXSize > 0 && nYSize > 0 )
            {
                int nWinX = (nXSize < 2) ? nXSize : 2;
                int nWinY = (nYSize < 2) ? nYSize : 2;
                double dfPct = 0.0;
                // Drives IGetDataCoverageStatus -> IsBlockAvailable.
                GDALGetDataCoverageStatus(hBand, 0, 0, nWinX, nWinY,
                                          GDAL_DATA_COVERAGE_STATUS_DATA,
                                          &dfPct);
            }
        }

        // Then walk the overview chain; each overview band read resolves
        // strile offsets through IsBlockAvailable (incl. the JPEG-overview
        // band path for JPEG-compressed sources with overviews).
        int nOverviews = GDALGetOverviewCount(hBand);
        if( nOverviews > 4 )
            nOverviews = 4;

        for( int iOvr = 0; iOvr < nOverviews; ++iOvr )
        {
            GDALRasterBandH hOvr = GDALGetOverview(hBand, iOvr);
            if( hOvr == NULL )
                continue;

            int nOX = GDALGetRasterBandXSize(hOvr);
            int nOY = GDALGetRasterBandYSize(hOvr);
            if( nOX <= 0 || nOY <= 0 )
                continue;

            // Tiny 1x1 read into a fixed stack buffer: no per-block heap
            // allocation, but the library must look up the strile for the
            // covering (overview) block -> IsBlockAvailable.
            double adfBuf[1] = { 0.0 };
            // Clamp requested offset to inside the overview.
            CPLErr eErr = GDALRasterIO(hOvr, GF_Read,
                                       0, 0, 1, 1,
                                       adfBuf, 1, 1,
                                       GDT_Float64, 0, 0);
            (void)eErr;

            // Also a bounded coverage query on the overview band.
            {
                int nWinX = (nOX < 2) ? nOX : 2;
                int nWinY = (nOY < 2) ? nOY : 2;
                double dfPct = 0.0;
                GDALGetDataCoverageStatus(hOvr, 0, 0, nWinX, nWinY,
                                          GDAL_DATA_COVERAGE_STATUS_DATA,
                                          &dfPct);
            }
        }
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // Keep the reference harness's byte-to-API mapping EXACTLY so the recorded
    // PoC (a FUZZER_FRIENDLY_ARCHIVE tar) remains a valid trigger.
    VSILFILE* fp = VSIFileFromMemBuffer( "/vsimem/test.tar",
            reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)), size, FALSE );
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    char** papszArgv = NULL;

    // Prevent generating too big output raster.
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
                // NEW ROUTE: before the anchored translate, drive the same
                // parsed GTiff state through the overview band read / coverage
                // path (GTiffJPEGOverviewBand::IReadBlock ->
                // IsBlockAvailable).  Bounded, tiny reads only — no
                // per-block heap allocation, so no harness-caused OOM.
                ExploreOverviews(hSrcDS);

                // Anchor: the recorded-PoC path.  GDALTranslate ->
                // GDALCreateCopy -> GTiffDataset::CreateCopy ->
                // GDALDatasetCopyWholeRaster -> IGetDataCoverageStatus ->
                // IsBlockAvailable.
                int bUsageError = FALSE;
                GDALDatasetH hOutDS = GDALTranslate("/vsimem/out.tif",
                                                    hSrcDS, psOptions,
                                                    &bUsageError);
                if( hOutDS != NULL )
                    GDALClose(hOutDS);

                GDALClose(hSrcDS);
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