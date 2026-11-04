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
    // Keep caches small so exploration never forces large RSS.
    CPLSetConfigOption("GDAL_CACHEMAX", "16");
    GDALAllRegister();
    return 0;
}

// Cheaply probe the data-coverage status of a band over a tiny (1x1 or
// small) window.  This drives GTiffRasterBand::IGetDataCoverageStatus ->
// GTiffDataset::IsBlockAvailable with an nBlockId computed from the band's
// block geometry WITHOUT allocating any raster buffers.  For JPEG-compressed
// GTiffs with overviews, the overview bands are GTiffJPEGOverviewBand, whose
// IReadBlock / coverage path is a distinct caller of IsBlockAvailable that
// shares the same tdir_count-vs-strile-array assumption.
static void ProbeCoverageTiny(GDALRasterBandH hBand)
{
    if( hBand == nullptr )
        return;
    const int nXSize = GDALGetRasterBandXSize(hBand);
    const int nYSize = GDALGetRasterBandYSize(hBand);
    if( nXSize <= 0 || nYSize <= 0 )
        return;

    GDALRasterBand* poBand = reinterpret_cast<GDALRasterBand*>(hBand);

    // Probe a couple of small windows at corners of the raster so that the
    // computed block ids span the strile count range (including the last
    // declared block), which is where the count-vs-allocation mismatch bites.
    const int anX[2] = { 0, (nXSize > 1) ? (nXSize - 1) : 0 };
    const int anY[2] = { 0, (nYSize > 1) ? (nYSize - 1) : 0 };
    for( int iy = 0; iy < 2; ++iy )
    {
        for( int ix = 0; ix < 2; ++ix )
        {
            double dfPct = 0.0;
            // 1x1 query: no raster buffer allocation, only block-availability
            // lookups through IsBlockAvailable.
            poBand->GetDataCoverageStatus(anX[ix], anY[iy], 1, 1, 0, &dfPct);
        }
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // Keep the reference harness byte-to-API mapping EXACTLY: the raw bytes
    // become the tar container at /vsimem/test.tar, read via /vsitar/.
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)), size, FALSE );
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // ---------------------------------------------------------------
    // EXPLORATION: open the source directly and drive the coverage /
    // overview-band path into IsBlockAvailable BEFORE the anchored
    // GDALTranslate call.  On the fixed build (where the anchored crash is
    // gone) the fuzzer then explores from here.  Kept allocation-free
    // (1x1 coverage queries only) so it cannot cause a harness OOM.
    // ---------------------------------------------------------------
    {
        GDALDatasetH hProbeDS =
            GDALOpen( "/vsitar//vsimem/test.tar/in", GA_ReadOnly );
        if( hProbeDS != nullptr )
        {
            const int nBands = GDALGetRasterCount(hProbeDS);
            // Limit to a few bands to keep per-input work small.
            const int nBandsToProbe = (nBands < 4) ? nBands : 4;
            for( int iBand = 1; iBand <= nBandsToProbe; ++iBand )
            {
                GDALRasterBandH hBand = GDALGetRasterBand(hProbeDS, iBand);
                if( hBand == nullptr )
                    continue;

                // Full-resolution band coverage probe.
                ProbeCoverageTiny(hBand);

                // Overview bands (GTiffJPEGOverviewBand for JPEG+overviews)
                // -> their coverage path reaches IsBlockAvailable too.
                const int nOvr = GDALGetOverviewCount(hBand);
                const int nOvrToProbe = (nOvr < 8) ? nOvr : 8;
                for( int iOvr = 0; iOvr < nOvrToProbe; ++iOvr )
                {
                    GDALRasterBandH hOvr = GDALGetOverview(hBand, iOvr);
                    ProbeCoverageTiny(hOvr);
                }
            }
            GDALClose(hProbeDS);
        }
    }

    // ---------------------------------------------------------------
    // ANCHOR: reproduce the reference harness's translate pipeline exactly,
    // so the recorded PoC still drives the known CreateCopy ->
    // GDALDatasetCopyWholeRaster -> IGetDataCoverageStatus -> IsBlockAvailable
    // path on the vulnerable build.
    // ---------------------------------------------------------------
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

    if( papszArgv != nullptr )
    {
        GDALTranslateOptions* psOptions =
            GDALTranslateOptionsNew(papszArgv, nullptr);
        if( psOptions )
        {
            GDALDatasetH hSrcDS =
                GDALOpen( "/vsitar//vsimem/test.tar/in", GA_ReadOnly );
            if( hSrcDS != nullptr )
            {
                int bUsageError = FALSE;
                GDALDatasetH hOutDS = GDALTranslate(
                    "/vsimem/out.tif", hSrcDS, psOptions, &bUsageError );
                if( hOutDS != nullptr )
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