/******************************************************************************
 * GDAL fuzzer harness — variant analysis for H4:
 *   GTiffJPEGOverviewBand::IReadBlock -> GTiffDataset::IsBlockAvailable
 *
 * Anchored on the recorded PoC's byte-to-API mapping (identical to the
 * reference gdal_translate_fuzzer.cpp), then diverges by opening the SAME
 * source dataset a second time and exercising overview-band reads directly,
 * which is a route into IsBlockAvailable that the translate path does not
 * take by itself.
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
    // Keep the block cache small so our exploration reads cannot balloon RSS.
    CPLSetConfigOption("GDAL_CACHEMAX", "16");
    GDALAllRegister();
    return 0;
}

// Explore the IsBlockAvailable region through the overview read path WITHOUT
// allocating any image buffers of our own: GetDataCoverageStatus internally
// calls IGetDataCoverageStatus -> IsBlockAvailable, so it drives the exact
// region (and for JPEG-overview bands the overview read path) with only a
// tiny stack double for the pct output. We deliberately do NOT read whole
// blocks (that caused harness-side OOM before).
static void ExploreCoverage(GDALDatasetH hDS)
{
    if( hDS == nullptr )
        return;

    GDALDataset* poDS = reinterpret_cast<GDALDataset*>(hDS);
    const int nBands = poDS->GetRasterCount();
    if( nBands <= 0 )
        return;

    const int nXSize = poDS->GetRasterXSize();
    const int nYSize = poDS->GetRasterYSize();
    if( nXSize <= 0 || nYSize <= 0 )
        return;

    // Only probe the first band to keep per-input work small and fast.
    GDALRasterBand* poBand = poDS->GetRasterBand(1);
    if( poBand == nullptr )
        return;

    // Full-resolution coverage query: reaches IGetDataCoverageStatus ->
    // IsBlockAvailable with a small query region (one block corner).
    {
        int nBXSize = 0, nBYSize = 0;
        poBand->GetBlockSize(&nBXSize, &nBYSize);
        if( nBXSize <= 0 ) nBXSize = 1;
        if( nBYSize <= 0 ) nBYSize = 1;
        int nW = nBXSize; if( nW > nXSize ) nW = nXSize;
        int nH = nBYSize; if( nH > nYSize ) nH = nYSize;
        double dfPct = 0.0;
        poBand->GetDataCoverageStatus(0, 0, nW, nH, 0, &dfPct);
    }

    // Overview-band coverage query: this is the H4 route. For a JPEG-
    // compressed GTiff with overviews, the overview band is a
    // GTiffJPEGOverviewBand whose coverage/read path calls IsBlockAvailable
    // on the overview directory's strile arrays.
    const int nOvrCount = poBand->GetOverviewCount();
    for( int iOvr = 0; iOvr < nOvrCount && iOvr < 8; ++iOvr )
    {
        GDALRasterBand* poOvr = poBand->GetOverview(iOvr);
        if( poOvr == nullptr )
            continue;
        const int nOX = poOvr->GetXSize();
        const int nOY = poOvr->GetYSize();
        if( nOX <= 0 || nOY <= 0 )
            continue;
        int nOBX = 0, nOBY = 0;
        poOvr->GetBlockSize(&nOBX, &nOBY);
        if( nOBX <= 0 ) nOBX = 1;
        if( nOBY <= 0 ) nOBY = 1;
        int nW = nOBX; if( nW > nOX ) nW = nOX;
        int nH = nOBY; if( nH > nOY ) nH = nOY;
        double dfPct = 0.0;
        // Drives GTiffJPEGOverviewBand coverage -> IsBlockAvailable.
        poOvr->GetDataCoverageStatus(0, 0, nW, nH, 0, &dfPct);
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // Keep the PoC byte-to-API mapping identical to the reference harness:
    // the raw (data, size) becomes the FUZZER_FRIENDLY_ARCHIVE tar in memory.
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        static_cast<vsi_l_offset>(size), FALSE );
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

    // ---- EXPLORATION (new route): open the source dataset directly and
    // drive overview-band coverage queries into IsBlockAvailable BEFORE the
    // anchored translate. This runs to completion on a fixed build, letting
    // the fuzzer explore the JPEG-overview read path from here. It allocates
    // no image buffers, so it cannot exhaust memory on its own.
    {
        GDALDatasetH hProbeDS =
            GDALOpen( "/vsitar//vsimem/test.tar/in", GA_ReadOnly );
        if( hProbeDS != NULL )
        {
            ExploreCoverage(hProbeDS);
            GDALClose(hProbeDS);
        }
    }

    // ---- ANCHOR: the exact reference-harness translate path, which on the
    // vulnerable build reproduces the recorded crash via CreateCopy ->
    // GDALDatasetCopyWholeRaster -> IGetDataCoverageStatus -> IsBlockAvailable.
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
                GDALDatasetH hOutDS = GDALTranslate(
                    "/vsimem/out.tif", hSrcDS, psOptions, NULL );
                if( hOutDS != NULL )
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