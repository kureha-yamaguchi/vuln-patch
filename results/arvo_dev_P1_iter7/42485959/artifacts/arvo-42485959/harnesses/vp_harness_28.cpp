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
    // Keep caches small so coverage probing cannot balloon memory.
    CPLSetConfigOption("GDAL_CACHEMAX", "16");
    GDALAllRegister();
    return 0;
}

// Cheap NEW ROUTE: drive overview + full-res bands through
// GetDataCoverageStatus with tiny (1x1) windows. This reaches
// GTiffRasterBand::IGetDataCoverageStatus -> GTiffDataset::IsBlockAvailable
// (and for JPEG-overview source files, the overview-band path), WITHOUT
// doing any full-block reads that would allocate large buffers / OOM.
static void ProbeCoverageCheap(GDALDataset* poDS)
{
    if( poDS == nullptr )
        return;

    const int nBands = poDS->GetRasterCount();
    if( nBands <= 0 )
        return;

    // Cap how many bands we touch, keep it small and bounded.
    const int nBandsToTouch = (nBands < 3) ? nBands : 3;

    for( int iBand = 1; iBand <= nBandsToTouch; ++iBand )
    {
        GDALRasterBand* poBand = poDS->GetRasterBand(iBand);
        if( poBand == nullptr )
            continue;

        const int nXS = poBand->GetXSize();
        const int nYS = poBand->GetYSize();
        if( nXS <= 0 || nYS <= 0 )
            continue;

        // Query coverage status on a tiny window at origin: this computes
        // nBlockId from block geometry and feeds it to IsBlockAvailable,
        // exercising the tdir_count-vs-array-size assumption without
        // reading any pixel data.
        double dfPct = 0.0;
        (void)poBand->GetDataCoverageStatus(0, 0, 1, 1, 0, &dfPct);

        // Also probe near the far corner (a larger nBlockId), still 1x1.
        const int nXOff = (nXS > 1) ? (nXS - 1) : 0;
        const int nYOff = (nYS > 1) ? (nYS - 1) : 0;
        (void)poBand->GetDataCoverageStatus(nXOff, nYOff, 1, 1, 0, &dfPct);

        // Now walk overviews (the JPEG-overview route of interest): each
        // overview band is a distinct caller of IsBlockAvailable.
        const int nOvr = poBand->GetOverviewCount();
        const int nOvrToTouch = (nOvr < 4) ? nOvr : 4;
        for( int iOvr = 0; iOvr < nOvrToTouch; ++iOvr )
        {
            GDALRasterBand* poOvr = poBand->GetOverview(iOvr);
            if( poOvr == nullptr )
                continue;
            const int nOX = poOvr->GetXSize();
            const int nOY = poOvr->GetYSize();
            if( nOX <= 0 || nOY <= 0 )
                continue;

            // Tiny coverage queries at origin and far corner of the
            // overview; this drives the overview band's IsBlockAvailable
            // with an nBlockId derived from overview geometry.
            (void)poOvr->GetDataCoverageStatus(0, 0, 1, 1, 0, &dfPct);
            const int nOXOff = (nOX > 1) ? (nOX - 1) : 0;
            const int nOYOff = (nOY > 1) ? (nOY - 1) : 0;
            (void)poOvr->GetDataCoverageStatus(nOXOff, nOYOff, 1, 1, 0, &dfPct);
        }
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // ---- Keep the reference harness's byte-to-API mapping EXACTLY. ----
    VSILFILE* fp = VSIFileFromMemBuffer( "/vsimem/test.tar",
            reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)), size, FALSE );
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    char** papszArgv = NULL;

    // Prevent generating too big output raster; set first so later invalid
    // args cannot override.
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
            // ---- NEW ROUTE (cheap): before the anchored translate, open the
            // source read-only and probe coverage/overviews with tiny
            // windows. On the FIXED build (where the overflow is gone) this
            // whole exploration runs; on the vulnerable build the overflow
            // may already fire here along the overview path. No big reads,
            // so no harness-induced OOM. ----
            {
                GDALDatasetH hProbeDS =
                    GDALOpen("/vsitar//vsimem/test.tar/in", GA_ReadOnly);
                if( hProbeDS != NULL )
                {
                    GDALDataset* poProbeDS =
                        reinterpret_cast<GDALDataset*>(hProbeDS);
                    ProbeCoverageCheap(poProbeDS);
                    GDALClose(hProbeDS);
                }
            }

            // ---- ANCHOR: the exact reference-harness call that the PoC was
            // shaped for; this reaches CreateCopy -> GDALDatasetCopyWholeRaster
            // -> IGetDataCoverageStatus -> IsBlockAvailable. ----
            GDALDatasetH hSrcDS =
                GDALOpen("/vsitar//vsimem/test.tar/in", GA_ReadOnly);
            if( hSrcDS != NULL )
            {
                GDALDatasetH hOutDS = GDALTranslate("/vsimem/out.tif",
                                                    hSrcDS, psOptions, NULL);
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