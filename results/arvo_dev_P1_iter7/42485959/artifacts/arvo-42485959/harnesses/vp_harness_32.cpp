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
    static bool inited = false;
    if( inited )
        return;
    inited = true;
    CPLSetConfigOption("GDAL_DATA", "/tmp");
    CPLSetConfigOption("CPL_TMPDIR", "/tmp");
    CPLSetConfigOption("DISABLE_OPEN_REAL_NETCDF_FILES", "YES");
    CPLSetConfigOption("GDAL_PDF_RENDERING_OPTIONS", "RASTER,VECTOR");
    CPLSetConfigOption("GDAL_WMS_ABORT_CURL_REQUEST", "YES");
    // Keep block cache tiny so no exploration path can accumulate memory.
    CPLSetConfigOption("GDAL_CACHEMAX", "8");
    GDALAllRegister();
}

// Cheap coverage probe: this drives
//   GDALRasterBand::GetDataCoverageStatus ->
//   GTiffRasterBand::IGetDataCoverageStatus ->
//   GTiffDataset::IsBlockAvailable
// and for overview bands, overview-band coverage/read paths, all without
// allocating any raster buffers (coverage status does not read pixels).
static void ProbeCoverage(GDALRasterBandH hBand)
{
    if( hBand == nullptr )
        return;
    GDALRasterBand* poBand = reinterpret_cast<GDALRasterBand*>(hBand);

    const int nXSize = poBand->GetXSize();
    const int nYSize = poBand->GetYSize();
    if( nXSize <= 0 || nYSize <= 0 )
        return;

    int nBlockXSize = 0;
    int nBlockYSize = 0;
    poBand->GetBlockSize(&nBlockXSize, &nBlockYSize);
    if( nBlockXSize <= 0 || nBlockYSize <= 0 )
        return;

    // Query a small window at the extreme corner. This forces computation of
    // the highest valid block id, which is exactly the index that
    // IsBlockAvailable checks against td_stripoffset_entry.tdir_count while
    // the real strile arrays may be smaller.
    const int nWinX = (nXSize > 1) ? (nXSize - 1) : 0;
    const int nWinY = (nYSize > 1) ? (nYSize - 1) : 0;
    double dfPct = 0.0;
    poBand->GetDataCoverageStatus(nWinX, nWinY, 1, 1, 0, &dfPct);

    // Also probe the origin window, cheap and exercises block id 0.
    poBand->GetDataCoverageStatus(0, 0, 1, 1, 0, &dfPct);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    // --- EXACT reference byte-to-API mapping for the PoC seed. ---
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        size, FALSE );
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

    // --- New route into the region, driven BEFORE the anchored translate. ---
    // Open the inner source dataset directly and run cheap coverage probes on
    // the full-resolution bands and on overview bands. The overview-band probe
    // is the route for H4: GTiffJPEGOverviewBand sits behind the overview band
    // objects, and coverage/availability queries on them reach IsBlockAvailable
    // along a path the coverage-only fix for the main band would miss.
    //
    // Crucially these probes allocate NO raster buffers, so they cannot OOM:
    // GetDataCoverageStatus only consults the strile offset/count arrays.
    {
        GDALDatasetH hProbeDS =
            GDALOpen( "/vsitar//vsimem/test.tar/in", GA_ReadOnly );
        if( hProbeDS != NULL )
        {
            GDALDataset* poDS = reinterpret_cast<GDALDataset*>(hProbeDS);
            const int nBands = poDS->GetRasterCount();
            const int nBandsToProbe = (nBands > 4) ? 4 : nBands;

            for( int iBand = 1; iBand <= nBandsToProbe; ++iBand )
            {
                GDALRasterBand* poBand = poDS->GetRasterBand(iBand);
                if( poBand == nullptr )
                    continue;

                // Full-resolution band coverage (IGetDataCoverageStatus path).
                ProbeCoverage(reinterpret_cast<GDALRasterBandH>(poBand));

                // Overview bands: this reaches the overview band objects,
                // including the GTiffJPEGOverviewBand family for JPEG-compressed
                // sources with internal overviews (H4).
                int nOverviews = poBand->GetOverviewCount();
                if( nOverviews > 8 )
                    nOverviews = 8;
                for( int iOvr = 0; iOvr < nOverviews; ++iOvr )
                {
                    GDALRasterBand* poOvr = poBand->GetOverview(iOvr);
                    if( poOvr == nullptr )
                        continue;
                    ProbeCoverage(
                        reinterpret_cast<GDALRasterBandH>(poOvr) );
                }
            }

            GDALClose(hProbeDS);
        }
    }

    // --- Anchor: reproduce the recorded createcopy / whole-raster-copy path. ---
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
                GDALDatasetH hOutDS =
                    GDALTranslate( "/vsimem/out", hSrcDS, psOptions, NULL );
                if( hOutDS != NULL )
                    GDALClose(hOutDS);
                GDALClose(hSrcDS);
            }
            GDALTranslateOptionsFree(psOptions);
        }
    }

    CSLDestroy(papszArgv);
    CPLPopErrorHandler();

    VSIUnlink("/vsimem/out");
    VSIUnlink("/vsimem/test.tar");

    return 0;
}