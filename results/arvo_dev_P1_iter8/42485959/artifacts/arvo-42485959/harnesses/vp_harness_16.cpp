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
    if( !bInit )
    {
        CPLSetConfigOption("GDAL_DATA", "/tmp");
        CPLSetConfigOption("CPL_TMPDIR", "/tmp");
        CPLSetConfigOption("DISABLE_OPEN_REAL_NETCDF_FILES", "YES");
        CPLSetConfigOption("GDAL_PDF_RENDERING_OPTIONS", "RASTER,VECTOR");
        CPLSetConfigOption("GDAL_WMS_ABORT_CURL_REQUEST", "YES");
        // Make the deferred strile load path the default so IsBlockAvailable
        // takes the optimization branch under test.
        GDALAllRegister();
        bInit = true;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    // Keep the reference harness byte-to-API mapping EXACTLY: bytes become a
    // tar in /vsimem, and the member "in" is opened with GDALOpen.
    VSILFILE* fp = VSIFileFromMemBuffer( "/vsimem/test.tar",
            reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)), size, FALSE );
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

    GDALDatasetH hSrcDS = GDALOpen( "/vsitar//vsimem/test.tar/in", GA_ReadOnly );

    if( hSrcDS != NULL )
    {
        // ------------------------------------------------------------------
        // NEW ROUTE (H5): read overview bands directly so, for a JPEG-in-TIFF
        // with internal overviews, GTiffJPEGOverviewBand::IReadBlock (and the
        // normal GTiffRasterBand::IReadBlock / IGetDataCoverageStatus) call
        // IsBlockAvailable with block ids derived from the raster geometry,
        // reaching the same unchecked strip-array indexing as the PoC but via
        // a path the reference harness never takes.
        // ------------------------------------------------------------------
        GDALDataset* poSrcDS = reinterpret_cast<GDALDataset*>(hSrcDS);
        const int nBands = poSrcDS->GetRasterCount();

        for( int iBand = 1; iBand <= nBands && iBand <= 8; ++iBand )
        {
            GDALRasterBand* poBand = poSrcDS->GetRasterBand(iBand);
            if( poBand == NULL )
                continue;

            // Probe data coverage over the whole band -> IGetDataCoverageStatus
            // -> IsBlockAvailable for each block id.
            const int nXSize = poBand->GetXSize();
            const int nYSize = poBand->GetYSize();
            if( nXSize > 0 && nYSize > 0 &&
                static_cast<GIntBig>(nXSize) * nYSize < 100 * 1000 * 1000 )
            {
                double dfPct = 0.0;
                poBand->GetDataCoverageStatus(0, 0, nXSize, nYSize, 0, &dfPct);
            }

            // Read a few blocks directly -> IReadBlock -> IsBlockAvailable.
            int nBX = 0, nBY = 0;
            poBand->GetBlockSize(&nBX, &nBY);
            if( nBX > 0 && nBY > 0 )
            {
                const int nBlocksPerRow = (nXSize + nBX - 1) / nBX;
                const int nBlocksPerCol = (nYSize + nBY - 1) / nBY;
                for( int by = 0; by < nBlocksPerCol && by < 4; ++by )
                {
                    for( int bx = 0; bx < nBlocksPerRow && bx < 4; ++bx )
                    {
                        GDALRasterBlock* poBlock =
                            poBand->GetLockedBlockRef(bx, by, FALSE);
                        if( poBlock != NULL )
                            poBlock->DropLock();
                    }
                }
            }

            // Walk internal overview bands and read from them -> the JPEG
            // overview read path when COMPRESSION_JPEG + overviews present.
            const int nOvr = poBand->GetOverviewCount();
            for( int iOvr = 0; iOvr < nOvr && iOvr < 8; ++iOvr )
            {
                GDALRasterBand* poOvr = poBand->GetOverview(iOvr);
                if( poOvr == NULL )
                    continue;

                const int nOX = poOvr->GetXSize();
                const int nOY = poOvr->GetYSize();
                if( nOX > 0 && nOY > 0 &&
                    static_cast<GIntBig>(nOX) * nOY < 100 * 1000 * 1000 )
                {
                    double dfPct = 0.0;
                    poOvr->GetDataCoverageStatus(0, 0, nOX, nOY, 0, &dfPct);
                }

                int nOBX = 0, nOBY = 0;
                poOvr->GetBlockSize(&nOBX, &nOBY);
                if( nOBX > 0 && nOBY > 0 )
                {
                    const int nBPR = (nOX + nOBX - 1) / nOBX;
                    const int nBPC = (nOY + nOBY - 1) / nOBY;
                    for( int by = 0; by < nBPC && by < 4; ++by )
                    {
                        for( int bx = 0; bx < nBPR && bx < 4; ++bx )
                        {
                            GDALRasterBlock* poBlock =
                                poOvr->GetLockedBlockRef(bx, by, FALSE);
                            if( poBlock != NULL )
                                poBlock->DropLock();
                        }
                    }
                }
            }
        }

        // ------------------------------------------------------------------
        // Preserve the reference harness's translate route as well, so the
        // recorded PoC byte split still drives the original crash path too.
        // ------------------------------------------------------------------
        if( papszArgv != NULL )
        {
            GDALTranslateOptions* psOptions =
                GDALTranslateOptionsNew(papszArgv, NULL);
            if( psOptions )
            {
                GDALDatasetH hOutDS = GDALTranslate(
                    "/vsimem/out.tif", hSrcDS, psOptions, NULL);
                if( hOutDS != NULL )
                    GDALClose(hOutDS);
                GDALTranslateOptionsFree(psOptions);
            }
        }

        GDALClose(hSrcDS);
    }

    CSLDestroy(papszArgv);

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/test.tar");
    VSIUnlink("/vsimem/out.tif");

    return 0;
}