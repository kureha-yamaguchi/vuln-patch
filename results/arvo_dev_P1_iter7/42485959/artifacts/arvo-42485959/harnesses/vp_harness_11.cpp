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

// One-time library initialisation (the reference harness does this in
// LLVMFuzzerInitialize; we fold it into a static first-call guard so the
// translation unit is self-contained).
static void EnsureInit()
{
    static bool bInit = false;
    if( bInit )
        return;
    bInit = true;
    CPLSetConfigOption("CPL_TMPDIR", "/tmp");
    CPLSetConfigOption("GDAL_WMS_ABORT_CURL_REQUEST", "YES");
    // Bound total memory so crafted huge images don't OOM the harness.
    CPLSetConfigOption("GDAL_CACHEMAX", "16");
    GDALAllRegister();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    // Keep the reference harness's byte-to-API mapping EXACTLY: the PoC is a
    // FUZZER_FRIENDLY_ARCHIVE tar whose member "in" is the crafted TIFF and
    // whose optional "cmd.txt" holds gdal_translate arguments.
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        size, FALSE );
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Open the source GTiff exactly as the reference harness does.
    GDALDatasetH hSrcDS =
        GDALOpen( "/vsitar//vsimem/test.tar/in", GA_ReadOnly );

    if( hSrcDS != NULL )
    {
        GDALDataset* poSrcDS = reinterpret_cast<GDALDataset*>(hSrcDS);

        // ---- NEW ROUTE (H4): drive the JPEG-overview band read path. ----
        // GTiffJPEGOverviewBand::IReadBlock is only reached when the source
        // has overview directories; GDALRasterBand::GetOverview() exposes the
        // overview bands, and reading a block from one dispatches through the
        // overview band's IReadBlock -> GTiffDataset::IsBlockAvailable with an
        // nBlockId derived from the (reduced) overview geometry. This is a
        // caller the coverage-query path does not touch, so a fix scoped to
        // IGetDataCoverageStatus could leave it exposed.
        const int nBands = poSrcDS->GetRasterCount();
        if( nBands > 0 )
        {
            // Only probe a bounded number of bands / overviews so we stay
            // fast and don't accumulate allocations across a huge image.
            const int nBandsToProbe = (nBands < 4) ? nBands : 4;
            for( int iBand = 1; iBand <= nBandsToProbe; ++iBand )
            {
                GDALRasterBand* poBand = poSrcDS->GetRasterBand(iBand);
                if( poBand == NULL )
                    continue;

                const int nOvrCount = poBand->GetOverviewCount();
                const int nOvrToProbe = (nOvrCount < 8) ? nOvrCount : 8;
                for( int iOvr = 0; iOvr < nOvrToProbe; ++iOvr )
                {
                    GDALRasterBand* poOvr = poBand->GetOverview(iOvr);
                    if( poOvr == NULL )
                        continue;

                    int nBXSize = 0, nBYSize = 0;
                    poOvr->GetBlockSize(&nBXSize, &nBYSize);
                    if( nBXSize <= 0 || nBYSize <= 0 )
                        continue;

                    const int nBlocksX =
                        (poOvr->GetXSize() + nBXSize - 1) / nBXSize;
                    const int nBlocksY =
                        (poOvr->GetYSize() + nBYSize - 1) / nBYSize;

                    // Walk the overview's blocks. Each ReadBlock drives
                    // GTiffJPEGOverviewBand::IReadBlock -> IsBlockAvailable
                    // with a block id derived from the overview geometry,
                    // which may index past the actually-allocated strile
                    // arrays if the on-disk count tags overstate them.
                    // Cap total iterations to keep the harness fast.
                    long nIter = 0;
                    const long nMaxIter = 4096;
                    for( int iBY = 0; iBY < nBlocksY && nIter < nMaxIter; ++iBY )
                    {
                        for( int iBX = 0;
                             iBX < nBlocksX && nIter < nMaxIter; ++iBX )
                        {
                            ++nIter;
                            GDALRasterBlock* poBlock =
                                poOvr->GetLockedBlockRef(iBX, iBY, FALSE);
                            if( poBlock != NULL )
                                poBlock->DropLock();
                        }
                    }
                }
            }
        }

        // ---- ANCHOR: the recorded PoC's own path (CreateCopy pipeline). ----
        // Still run gdal_translate on the same source so the PoC bytes drive
        // GDALTranslate -> GDALCreateCopy -> GTiffDataset::CreateCopy ->
        // GDALDatasetCopyWholeRaster -> IGetDataCoverageStatus ->
        // IsBlockAvailable, keeping this a valid seed for the PoC.
        char** papszArgv = NULL;
        papszArgv = CSLAddString(papszArgv, "-limit_outsize");
        papszArgv = CSLAddString(papszArgv, "1000000");

        VSILFILE* fpCmd =
            VSIFOpenL("/vsitar//vsimem/test.tar/cmd.txt", "rb");
        if( fpCmd != NULL )
        {
            const char* pszLine = NULL;
            while( (pszLine = CPLReadLineL(fpCmd)) != NULL )
            {
                if( !EQUAL(pszLine, "-limit_outsize") )
                    papszArgv = CSLAddString(papszArgv, pszLine);
            }
            VSIFCloseL(fpCmd);
        }

        GDALTranslateOptions* psOptions =
            GDALTranslateOptionsNew(papszArgv, NULL);
        if( psOptions != NULL )
        {
            GDALDatasetH hOutDS = GDALTranslate(
                "/vsimem/out.tif", hSrcDS, psOptions, NULL );
            if( hOutDS != NULL )
                GDALClose(hOutDS);
            GDALTranslateOptionsFree(psOptions);
        }
        CSLDestroy(papszArgv);

        GDALClose(hSrcDS);
    }

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/out.tif");
    VSIUnlink("/vsimem/test.tar");

    return 0;
}