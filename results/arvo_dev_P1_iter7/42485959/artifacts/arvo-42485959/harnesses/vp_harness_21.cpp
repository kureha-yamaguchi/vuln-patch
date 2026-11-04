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
    if( bInit )
        return;
    bInit = true;
    CPLSetConfigOption("CPL_TMPDIR", "/tmp");
    CPLSetConfigOption("DISABLE_OPEN_REAL_NETCDF_FILES", "YES");
    CPLSetConfigOption("GDAL_PDF_RENDERING_OPTIONS", "RASTER,VECTOR");
    CPLSetConfigOption("GDAL_WMS_ABORT_CURL_REQUEST", "YES");
    // Keep the block cache tiny so coverage queries that force strile fill
    // cannot accumulate large allocations: we do only metadata-level work.
    CPLSetConfigOption("GDAL_CACHEMAX", "8");
    GDALAllRegister();
}

// Probe the data-coverage status of a band over a small window.  This drives
// IGetDataCoverageStatus -> IsBlockAvailable, which is the region of interest.
// We deliberately never read any pixels, so no large raster buffers are ever
// allocated: the only work is the strile offset/count lookup inside
// IsBlockAvailable.
static void ProbeCoverage(GDALRasterBand* poBand)
{
    if( poBand == nullptr )
        return;

    const int nXSize = poBand->GetXSize();
    const int nYSize = poBand->GetYSize();
    if( nXSize <= 0 || nYSize <= 0 )
        return;

    int nBlockX = 0;
    int nBlockY = 0;
    poBand->GetBlockSize(&nBlockX, &nBlockY);
    if( nBlockX <= 0 || nBlockY <= 0 )
        return;

    // Query a tiny window at the origin (single coverage call), and one at the
    // far corner so a large declared strip/tile count yields a large nBlockId
    // that is validated against tdir_count inside IsBlockAvailable.
    const int nQX = (nXSize < 2) ? nXSize : 2;
    const int nQY = (nYSize < 2) ? nYSize : 2;

    poBand->GetDataCoverageStatus(0, 0, nQX, nQY, 0, nullptr);

    int nFarX = nXSize - nQX;
    int nFarY = nYSize - nQY;
    if( nFarX < 0 ) nFarX = 0;
    if( nFarY < 0 ) nFarY = 0;
    poBand->GetDataCoverageStatus(nFarX, nFarY, nQX, nQY, 0, nullptr);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    // ---- Same byte-to-API mapping as the reference harness ----
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        size, FALSE);
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // ---- NEW ROUTE: open the source dataset directly and drive the
    //      overview / full-res band coverage-status path into
    //      IsBlockAvailable BEFORE the anchored translate. For a
    //      JPEG-compressed GTiff with internal overviews this reaches
    //      GTiffJPEGOverviewBand::IReadBlock / IGetDataCoverageStatus ->
    //      IsBlockAvailable. We only do metadata-level coverage queries,
    //      never pixel reads, so no large buffers are allocated. ----
    {
        GDALDatasetH hProbeDS =
            GDALOpen("/vsitar//vsimem/test.tar/in", GA_ReadOnly);
        if( hProbeDS != nullptr )
        {
            GDALDataset* poDS = reinterpret_cast<GDALDataset*>(hProbeDS);
            const int nBands = poDS->GetRasterCount();
            // Cap the number of bands we touch to keep work bounded.
            const int nBandsToProbe = (nBands < 4) ? nBands : 4;
            for( int iBand = 1; iBand <= nBandsToProbe; ++iBand )
            {
                GDALRasterBand* poBand = poDS->GetRasterBand(iBand);
                if( poBand == nullptr )
                    continue;

                // Full-resolution band coverage probe.
                ProbeCoverage(poBand);

                // Overview bands: this is the JPEG-overview route
                // (GTiffJPEGOverviewBand). Only coverage queries, no reads.
                const int nOvr = poBand->GetOverviewCount();
                const int nOvrToProbe = (nOvr < 8) ? nOvr : 8;
                for( int iOvr = 0; iOvr < nOvrToProbe; ++iOvr )
                {
                    GDALRasterBand* poOvr = poBand->GetOverview(iOvr);
                    ProbeCoverage(poOvr);
                }
            }
            GDALClose(hProbeDS);
        }
    }

    // ---- Anchor: reproduce the reference harness's translate path, which
    //      drives GDALDatasetCopyWholeRaster -> IGetDataCoverageStatus ->
    //      IsBlockAvailable (the recorded PoC path). ----
    char** papszArgv = nullptr;

    // Prevent generating too big output raster.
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
                GDALDatasetH hOutDS = GDALTranslate(
                    "/vsimem/out.tif", hSrcDS, psOptions, nullptr);
                if( hOutDS != nullptr )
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