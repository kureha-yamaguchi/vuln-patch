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

extern "C" int LLVMFuzzerInitialize(int* /*argc*/, char*** argv)
{
    const char* exe_path = (*argv)[0];
    CPLSetConfigOption("GDAL_DATA", CPLGetPath(exe_path));
    CPLSetConfigOption("CPL_TMPDIR", "/tmp");
    CPLSetConfigOption("DISABLE_OPEN_REAL_NETCDF_FILES", "YES");
    CPLSetConfigOption("GDAL_PDF_RENDERING_OPTIONS", "RASTER,VECTOR");
    CPLSetConfigOption("GDAL_WMS_ABORT_CURL_REQUEST", "YES");
    // Keep memory bounded: small block cache so exploratory block reads
    // cannot grow RSS without limit.
    CPLSetConfigOption("GDAL_CACHEMAX", "16");
    GDALAllRegister();
    return 0;
}

// Explore the GTiffJPEGOverviewBand::IReadBlock -> IsBlockAvailable route.
// We open the source dataset ourselves (same bytes, same /vsitar path as the
// reference harness), walk any overview levels on band 1 and read a *single*
// small block from each. This drives the overview band read path (which for
// JPEG-compressed GTiffs lands in GTiffJPEGOverviewBand::IReadBlock, calling
// IsBlockAvailable with an nBlockId derived from the overview block geometry)
// without allocating large buffers. Then we fall through to the anchored
// GDALTranslate exactly as the reference harness does, so the recorded PoC
// still reaches the known createcopy route unchanged.
static void ExploreOverviews(const char* pszName)
{
    GDALDatasetH hDS = GDALOpen(pszName, GA_ReadOnly);
    if( hDS == NULL )
        return;

    int nBands = GDALGetRasterCount(hDS);
    // Limit how many bands we probe to keep per-input work tiny.
    if( nBands > 4 )
        nBands = 4;

    for( int iBand = 1; iBand <= nBands; ++iBand )
    {
        GDALRasterBandH hBand = GDALGetRasterBand(hDS, iBand);
        if( hBand == NULL )
            continue;

        GDALRasterBand* poBand = reinterpret_cast<GDALRasterBand*>(hBand);

        // First, read one block of the full-resolution band. This exercises
        // GTiffRasterBand::IReadBlock -> IsBlockAvailable on a single block.
        int nBX = 0, nBY = 0;
        poBand->GetBlockSize(&nBX, &nBY);
        if( nBX > 0 && nBY > 0 &&
            static_cast<GIntBig>(nBX) * nBY <= 4096 * 4096 )
        {
            // Just the first block; GetLockedBlockRef drives IReadBlock and
            // thus IsBlockAvailable, and we release immediately so nothing
            // accumulates.
            GDALRasterBlock* poBlock = poBand->GetLockedBlockRef(0, 0, FALSE);
            if( poBlock != NULL )
                poBlock->DropLock();
        }

        // Now walk overview levels and read a single block of each. For a
        // JPEG-compressed GTiff with internal overviews this routes into
        // GTiffJPEGOverviewBand::IReadBlock, which also calls IsBlockAvailable
        // with an nBlockId computed from the (possibly over-declared) overview
        // strip/tile geometry.
        int nOverviews = poBand->GetOverviewCount();
        if( nOverviews > 8 )
            nOverviews = 8;
        for( int iOvr = 0; iOvr < nOverviews; ++iOvr )
        {
            GDALRasterBand* poOvr = poBand->GetOverview(iOvr);
            if( poOvr == NULL )
                continue;
            int nOBX = 0, nOBY = 0;
            poOvr->GetBlockSize(&nOBX, &nOBY);
            if( nOBX <= 0 || nOBY <= 0 )
                continue;
            if( static_cast<GIntBig>(nOBX) * nOBY > 4096 * 4096 )
                continue;
            GDALRasterBlock* poOBlock = poOvr->GetLockedBlockRef(0, 0, FALSE);
            if( poOBlock != NULL )
                poOBlock->DropLock();
        }
    }

    GDALClose(hDS);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *buf, size_t len)
{
    VSILFILE* fp = VSIFileFromMemBuffer( "/vsimem/test.tar",
            reinterpret_cast<GByte*>(const_cast<uint8_t*>(buf)), len, FALSE );
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // ----- NEW ROUTE: overview/full-res band read before the anchored call.
    // Same source member, same /vsitar path, same bytes as the reference
    // harness uses for GDALOpen. This drives the input through
    // GTiffJPEGOverviewBand::IReadBlock / GTiffRasterBand::IReadBlock ->
    // IsBlockAvailable, a route no accepted harness exercises.
    ExploreOverviews("/vsitar//vsimem/test.tar/in");

    // ----- ANCHOR: reproduce the reference harness's createcopy route
    // exactly, so the recorded PoC still reaches the known crash site via
    // GDALTranslate -> GDALCreateCopy -> GTiffDataset::CreateCopy ->
    // GDALDatasetCopyWholeRaster -> IGetDataCoverageStatus -> IsBlockAvailable.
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
                int bUsageError = FALSE;
                GDALDatasetH hOutDS = GDALTranslate(
                    "/vsimem/out", hSrcDS, psOptions, &bUsageError );
                if( hOutDS != NULL )
                    GDALClose(hOutDS);
                GDALClose(hSrcDS);
            }
            GDALTranslateOptionsFree(psOptions);
        }
        CSLDestroy(papszArgv);
    }

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/out");
    VSIUnlink("/vsimem/test.tar");

    return 0;
}