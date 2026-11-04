/******************************************************************************
 * GDAL fuzz harness — H4 variant: GTiffJPEGOverviewBand::IReadBlock route
 *
 * Root cause under analysis: GTiffDataset::IsBlockAvailable trusts the TIFF
 * StripOffsets/StripByteCounts tdir_count over the actually-allocated
 * td_stripoffset / td_stripbytecount arrays (sized by td_nstrips via the
 * libtiff strile fill). A crafted TIFF whose declared strip-count tags exceed
 * the allocated array lets a valid nBlockId index past the heap allocation.
 *
 * This harness keeps the reference harness's EXACT byte-to-API mapping for the
 * recorded PoC (a FUZZER_FRIENDLY_ARCHIVE tar parsed into /vsimem, driven
 * through GDALTranslate), so the seeded PoC still crashes the vulnerable build.
 *
 * It then EXPLORES a new route into IsBlockAvailable that no accepted harness
 * takes: it opens any overview sub-datasets of the source (which, for a
 * JPEG-compressed GTiff with internal reduced-resolution IFDs, map to
 * GTiffJPEGOverviewBand) and queries their data coverage status. That drives
 * GTiffJPEGOverviewBand::IReadBlock / IGetDataCoverageStatus ->
 * IsBlockAvailable along a path the coverage-only / createcopy fix may miss.
 *
 * Resource discipline (previous attempts OOM'd): a tiny GDAL block cache cap,
 * NO full-block raster reads, strict small bounds on raster/overview geometry
 * before any per-block query, and coverage queries limited to one small window.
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
    // Keep per-input memory tiny: cap the GDAL block cache hard so no
    // fuzzed geometry can balloon the heap through cached block loads.
    CPLSetConfigOption("GDAL_CACHEMAX", "16");
    GDALAllRegister();
}

int LLVMFuzzerInitialize(int* /*argc*/, char*** argv)
{
    const char* exe_path = (*argv)[0];
    CPLSetConfigOption("GDAL_DATA", CPLGetPath(exe_path));
    EnsureInit();
    return 0;
}

// Bounds past which we refuse to issue any per-block / coverage query, so the
// harness itself can never drive a huge allocation. IsBlockAvailable is reached
// from a single small coverage window; a real overflow fires on the first
// out-of-bounds nBlockId regardless of raster size, so small windows suffice.
static const int kMaxDim = 8192;

// Issue a single small data-coverage query on the given band. This funnels
// through IGetDataCoverageStatus -> IsBlockAvailable for whatever band type
// (full-res GTiffRasterBand, GTiffJPEGOverviewBand, GTiffOddBitsBand) backs it.
static void ProbeBandCoverage(GDALRasterBand* poBand)
{
    if( poBand == nullptr )
        return;

    int nXSize = poBand->GetXSize();
    int nYSize = poBand->GetYSize();
    if( nXSize <= 0 || nYSize <= 0 )
        return;
    if( nXSize > kMaxDim || nYSize > kMaxDim )
    {
        // Still safe to query a tiny window: nBlockId is computed from block
        // geometry, and even a 1x1 window at the origin exercises
        // IsBlockAvailable for block (0,0). Clamp the window, keep it small.
        nXSize = 1;
        nYSize = 1;
    }

    // Probe a small window at the origin (reaches block 0), and a small window
    // at the far corner (reaches the last block id, the most likely to index
    // past an under-allocated strile array).
    int nW = nXSize > 4 ? 4 : nXSize;
    int nH = nYSize > 4 ? 4 : nYSize;

    double dfPct = 0.0;
    poBand->GetDataCoverageStatus(0, 0, nW, nH, 0, &dfPct);

    int nFullX = poBand->GetXSize();
    int nFullY = poBand->GetYSize();
    if( nFullX > 0 && nFullY > 0 )
    {
        int nXOff = nFullX - nW;
        int nYOff = nFullY - nH;
        if( nXOff < 0 ) nXOff = 0;
        if( nYOff < 0 ) nYOff = 0;
        dfPct = 0.0;
        poBand->GetDataCoverageStatus(nXOff, nYOff, nW, nH, 0, &dfPct);
    }
}

// Explore the source dataset's bands and, crucially, its OVERVIEW bands.
// For a JPEG-compressed GTiff with internal reduced-resolution directories,
// GetOverview() returns bands backed by GTiffJPEGOverviewBand, whose
// IReadBlock/IGetDataCoverageStatus path reaches IsBlockAvailable — the
// H4 sibling site. No pixel data is ever read here; only coverage queries.
static void ExploreOverviews(GDALDatasetH hDS)
{
    if( hDS == nullptr )
        return;
    GDALDataset* poDS = reinterpret_cast<GDALDataset*>(hDS);

    int nBands = poDS->GetRasterCount();
    if( nBands <= 0 )
        return;
    if( nBands > 4 )
        nBands = 4; // bound work

    for( int iBand = 1; iBand <= nBands; ++iBand )
    {
        GDALRasterBand* poBand = poDS->GetRasterBand(iBand);
        if( poBand == nullptr )
            continue;

        // Full-resolution band coverage query (GTiffRasterBand /
        // GTiffOddBitsBand path into IsBlockAvailable).
        ProbeBandCoverage(poBand);

        int nOvr = poBand->GetOverviewCount();
        if( nOvr < 0 )
            nOvr = 0;
        if( nOvr > 8 )
            nOvr = 8; // bound work

        for( int iOvr = 0; iOvr < nOvr; ++iOvr )
        {
            GDALRasterBand* poOvr = poBand->GetOverview(iOvr);
            // Overview band coverage query — GTiffJPEGOverviewBand path for
            // JPEG-compressed GTiff with internal overviews.
            ProbeBandCoverage(poOvr);
        }
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    // ---- EXACT reference byte-to-API mapping (preserve PoC validity) ----
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        static_cast<vsi_l_offset>(size), FALSE );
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
                // ---- NEW ROUTE (before the anchored translate) ----
                // Drive the SAME parsed source through the overview/full-res
                // data-coverage path into IsBlockAvailable. On the fixed build
                // (where the translate crash is gone) the fuzzer keeps
                // exploring this route from here; on the vulnerable build an
                // under-allocated strile array overflows here or in translate.
                ExploreOverviews(hSrcDS);

                // ---- ANCHOR: the reference createcopy/translate route ----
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

    VSIUnlink("/vsimem/test.tar");
    VSIUnlink("/vsimem/out.tif");

    return 0;
}