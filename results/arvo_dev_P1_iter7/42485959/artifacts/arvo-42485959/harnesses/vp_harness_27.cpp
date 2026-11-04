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
    // Keep the block cache tiny so our exploratory coverage queries cannot
    // accumulate memory; the anchored translate path is bounded by
    // -limit_outsize anyway.
    CPLSetConfigOption("GDAL_CACHEMAX", "16");
    GDALAllRegister();
    return 0;
}

// Cheap probe: walk overview bands and ask for data-coverage status of a
// single tiny (1x1) window at block origin. This drives
// GTiffJPEGOverviewBand::IReadBlock / GTiffRasterBand::IGetDataCoverageStatus
// -> GTiffDataset::IsBlockAvailable along the OVERVIEW route, without reading
// any pixel buffers (so no large allocations, no OOM).
static void ProbeOverviewCoverage(GDALDatasetH hDS)
{
    if( hDS == NULL )
        return;
    int nBands = GDALGetRasterCount(hDS);
    if( nBands <= 0 )
        return;

    // Limit how much work we do regardless of fuzzed geometry.
    const int kMaxBands = 2;
    const int kMaxOvr   = 4;

    for( int iBand = 1; iBand <= nBands && iBand <= kMaxBands; ++iBand )
    {
        GDALRasterBandH hBand = GDALGetRasterBand(hDS, iBand);
        if( hBand == NULL )
            continue;

        int nOvr = GDALGetOverviewCount(hBand);
        for( int iOvr = 0; iOvr < nOvr && iOvr < kMaxOvr; ++iOvr )
        {
            GDALRasterBandH hOvr = GDALGetOverview(hBand, iOvr);
            if( hOvr == NULL )
                continue;

            int nOX = GDALGetRasterBandXSize(hOvr);
            int nOY = GDALGetRasterBandYSize(hOvr);
            if( nOX <= 0 || nOY <= 0 )
                continue;

            // Query coverage of just the first pixel: this computes an
            // nBlockId for block (0,0) and passes it to IsBlockAvailable,
            // which is exactly the trusted-tdir_count-vs-array route for the
            // overview band. No pixel data is fetched.
            GDALRasterBand* poOvr = reinterpret_cast<GDALRasterBand*>(hOvr);
            double dfPct = 0.0;
            poOvr->GetDataCoverageStatus(0, 0, 1, 1,
                                         GDAL_DATA_COVERAGE_STATUS_DATA,
                                         &dfPct);
        }
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // ---- Exactly the reference harness byte-to-API mapping for the PoC. ----
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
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
                // ---- NEW ROUTE (driven BEFORE the anchored translate) ----
                // Exercise the overview-band caller of IsBlockAvailable
                // (H4: GTiffJPEGOverviewBand::IReadBlock path) via a cheap,
                // bounded coverage query. On the fixed build this runs to
                // completion and seeds exploration of the overview route;
                // on the vulnerable build it can over-read the strile array
                // from a different caller than the PoC's.
                ProbeOverviewCoverage(hSrcDS);

                // ---- ANCHOR: reproduce the PoC path. ----
                GDALDatasetH hOutDS = GDALTranslate(
                    "/vsimem/out.tif", hSrcDS, psOptions, NULL );
                if( hOutDS )
                    GDALClose(hOutDS);

                GDALClose(hSrcDS);
            }
            GDALTranslateOptionsFree(psOptions);
        }
        CSLDestroy(papszArgv);
    }

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/test.tar");
    VSIUnlink("/vsimem/out.tif");

    return 0;
}