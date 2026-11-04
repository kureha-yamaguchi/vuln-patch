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
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *buf, size_t len);

int LLVMFuzzerInitialize(int* /*argc*/, char*** argv)
{
    const char* exe_path = (*argv)[0];
    CPLSetConfigOption("GDAL_DATA", CPLGetPath(exe_path));
    CPLSetConfigOption("CPL_TMPDIR", "/tmp");
    CPLSetConfigOption("DISABLE_OPEN_REAL_NETCDF_FILES", "YES");
    CPLSetConfigOption("GDAL_PDF_RENDERING_OPTIONS", "RASTER,VECTOR");
    CPLSetConfigOption("GDAL_WMS_ABORT_CURL_REQUEST", "YES");
    GDALAllRegister();
    return 0;
}

// Explore the GTiffJPEGOverviewBand::IReadBlock / IsBlockAvailable route.
// We open the embedded source dataset directly and, after driving the PoC
// through GDALTranslate, we walk the overview bands and read blocks so that
// a JPEG-in-TIFF with overviews reaches GTiffJPEGOverviewBand::IReadBlock,
// which calls IsBlockAvailable with a block id derived from the overview
// geometry -- the same deferred-strile array indexing as the recorded crash.
static void ExploreOverviewReads(const char* pszSrc)
{
    GDALDatasetH hDS = GDALOpen(pszSrc, GA_ReadOnly);
    if( hDS == NULL )
        return;

    GDALDataset* poDS = reinterpret_cast<GDALDataset*>(hDS);
    const int nBands = poDS->GetRasterCount();
    for( int iBand = 1; iBand <= nBands; ++iBand )
    {
        GDALRasterBand* poBand = poDS->GetRasterBand(iBand);
        if( poBand == NULL )
            continue;

        // Query data coverage status over the whole band; this exercises
        // GTiffRasterBand::IGetDataCoverageStatus -> IsBlockAvailable.
        int nXSize = poBand->GetXSize();
        int nYSize = poBand->GetYSize();
        if( nXSize > 0 && nYSize > 0 )
        {
            double dfPct = 0.0;
            poBand->GetDataCoverageStatus(0, 0,
                                          nXSize > 4096 ? 4096 : nXSize,
                                          nYSize > 4096 ? 4096 : nYSize,
                                          0, &dfPct);
        }

        // Read the main band's first block (GTiffRasterBand/GTiffOddBitsBand
        // IReadBlock -> IsBlockAvailable).
        int nBXMain = 0, nBYMain = 0;
        poBand->GetBlockSize(&nBXMain, &nBYMain);
        {
            GDALRasterBlock* poBlk = poBand->GetLockedBlockRef(0, 0, TRUE);
            if( poBlk != NULL )
                poBlk->DropLock();
        }

        // Walk overviews: reading overview-band blocks drives
        // GTiffJPEGOverviewBand::IReadBlock (for JPEG-compressed TIFFs with
        // internal overviews) -> IsBlockAvailable with a block id computed
        // from the overview geometry.
        const int nOvr = poBand->GetOverviewCount();
        for( int iOvr = 0; iOvr < nOvr && iOvr < 8; ++iOvr )
        {
            GDALRasterBand* poOvr = poBand->GetOverview(iOvr);
            if( poOvr == NULL )
                continue;

            int nBX = 0, nBY = 0;
            poOvr->GetBlockSize(&nBX, &nBY);
            if( nBX <= 0 || nBY <= 0 )
                continue;

            const int nOX = poOvr->GetXSize();
            const int nOY = poOvr->GetYSize();
            if( nOX <= 0 || nOY <= 0 )
                continue;

            const int nBlocksX = (nOX + nBX - 1) / nBX;
            const int nBlocksY = (nOY + nBY - 1) / nBY;

            // Query coverage on the overview band too.
            {
                double dfPct = 0.0;
                poOvr->GetDataCoverageStatus(0, 0,
                                             nOX > 4096 ? 4096 : nOX,
                                             nOY > 4096 ? 4096 : nOY,
                                             0, &dfPct);
            }

            int nRead = 0;
            for( int by = 0; by < nBlocksY && nRead < 64; ++by )
            {
                for( int bx = 0; bx < nBlocksX && nRead < 64; ++bx )
                {
                    GDALRasterBlock* poBlk =
                        poOvr->GetLockedBlockRef(bx, by, TRUE);
                    if( poBlk != NULL )
                        poBlk->DropLock();
                    ++nRead;
                }
            }
        }
    }

    GDALClose(hDS);
}

int LLVMFuzzerTestOneInput(const uint8_t *buf, size_t len)
{
    // ---- Preserve the reference harness byte-to-API mapping exactly so the
    //      recorded PoC still reaches GDALTranslate the same way. ----
    VSILFILE* fp = VSIFileFromMemBuffer( "/vsimem/test.tar",
            reinterpret_cast<GByte*>(const_cast<uint8_t*>(buf)), len, FALSE );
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

    // ---- New route: before running GDALTranslate, open the embedded source
    //      dataset directly and drive the JPEG-overview read path so the
    //      fuzzer explores GTiffJPEGOverviewBand::IReadBlock -> IsBlockAvailable
    //      even on the fixed build where the CopyWholeRaster crash is gone. ----
    ExploreOverviewReads("/vsitar//vsimem/test.tar/in");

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
                GDALDatasetH hOutDS = GDALTranslate("/vsimem/out.tif", hSrcDS,
                                                    psOptions, &bUsageError);
                if( hOutDS != NULL )
                    GDALClose(hOutDS);
                GDALClose(hSrcDS);
            }
            GDALTranslateOptionsFree(psOptions);
        }
    }

    CSLDestroy(papszArgv);

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/test.tar");
    VSIUnlink("/vsimem/out.tif");

    return 0;
}