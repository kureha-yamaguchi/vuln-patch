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

static void EnsureInit()
{
    static bool inited = false;
    if( !inited )
    {
        CPLSetConfigOption("GDAL_DATA", "/tmp");
        CPLSetConfigOption("CPL_TMPDIR", "/tmp");
        CPLSetConfigOption("DISABLE_OPEN_REAL_NETCDF_FILES", "YES");
        CPLSetConfigOption("GDAL_PDF_RENDERING_OPTIONS", "RASTER,VECTOR");
        CPLSetConfigOption("GDAL_WMS_ABORT_CURL_REQUEST", "YES");
        GDALAllRegister();
        inited = true;
    }
}

// Drive GTiffRasterBand::IReadBlock -> GTiffDataset::IsBlockAvailable on the
// source dataset directly, exercising the H1 route (block read rather than
// CopyWholeRaster). This runs before the anchored GDALTranslate call so that
// on a fixed build the new route is still explored.
static void ExploreReadBlocks()
{
    GDALDatasetH hDS = GDALOpen("/vsitar//vsimem/test.tar/in", GA_ReadOnly);
    if( hDS == nullptr )
        return;

    try
    {
        GDALDataset* poDS = reinterpret_cast<GDALDataset*>(hDS);
        const int nBands = poDS->GetRasterCount();
        for( int iBand = 1; iBand <= nBands; ++iBand )
        {
            GDALRasterBand* poBand = poDS->GetRasterBand(iBand);
            if( poBand == nullptr )
                continue;

            int nBXSize = 0, nBYSize = 0;
            poBand->GetBlockSize(&nBXSize, &nBYSize);
            if( nBXSize <= 0 || nBYSize <= 0 )
                continue;

            const int nXSize = poBand->GetXSize();
            const int nYSize = poBand->GetYSize();
            if( nXSize <= 0 || nYSize <= 0 )
                continue;

            const int nBlocksPerRow = (nXSize + nBXSize - 1) / nBXSize;
            const int nBlocksPerCol = (nYSize + nBYSize - 1) / nBYSize;

            // Keep the amount of work bounded to avoid harness-side OOM/timeout.
            const int nMaxBlocksX = nBlocksPerRow < 64 ? nBlocksPerRow : 64;
            const int nMaxBlocksY = nBlocksPerCol < 64 ? nBlocksPerCol : 64;

            for( int iY = 0; iY < nMaxBlocksY; ++iY )
            {
                for( int iX = 0; iX < nMaxBlocksX; ++iX )
                {
                    // GetLockedBlockRef triggers IReadBlock, which calls
                    // IsBlockAvailable with a block id derived from iX/iY.
                    GDALRasterBlock* poBlock =
                        poBand->GetLockedBlockRef(iX, iY, FALSE);
                    if( poBlock != nullptr )
                        poBlock->DropLock();
                }
            }

            // Also drive the data-coverage status path (IGetDataCoverageStatus
            // -> IsBlockAvailable) over the whole band in one call.
            double dfPct = 0.0;
            CPL_IGNORE_RET_VAL(
                poBand->GetDataCoverageStatus(0, 0, nXSize, nYSize, 0, &dfPct));
        }
    }
    catch( ... )
    {
        GDALClose(hDS);
        return;
    }

    GDALClose(hDS);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    // Reproduce the reference harness's byte-to-API mapping EXACTLY: the input
    // is a FUZZER_FRIENDLY_ARCHIVE tar materialised in /vsimem, with members
    // "cmd.txt" and "in".
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        size, FALSE );
    if( fp )
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // NEW ROUTE: drive source-band block reads before the anchored translate.
    // On the vulnerable build the overflow can fire here in
    // GTiffRasterBand::IReadBlock -> GTiffDataset::IsBlockAvailable; on a fixed
    // build this route is still explored fully.
    ExploreReadBlocks();

    // ANCHOR: replay the reference harness's GDALTranslate path with the exact
    // same option construction, so the recorded PoC remains a valid seed and
    // the known CreateCopy/CopyWholeRaster route is still reachable.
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
                if( hOutDS )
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