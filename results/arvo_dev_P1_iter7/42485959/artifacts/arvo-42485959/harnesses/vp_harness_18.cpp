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
    // Keep the block cache tiny so no exploration path can accumulate RSS.
    CPLSetConfigOption("GDAL_CACHEMAX", "8");
    GDALAllRegister();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    // Reproduce the reference harness byte-to-API mapping EXACTLY:
    // the whole (data,size) buffer is a tar whose member "in" is the TIFF.
    VSILFILE* fp = VSIFileFromMemBuffer( "/vsimem/test.tar",
            reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)), size, FALSE );
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // ---------------------------------------------------------------
    // NEW ROUTE (H4): open the source directly and drive the GTiff
    // (JPEG) overview bands through GetDataCoverageStatus, which calls
    // GTiffRasterBand::IGetDataCoverageStatus -> IsBlockAvailable, and
    // for overview/JPEG bands reaches GTiffJPEGOverviewBand::IReadBlock.
    //
    // This is done with a *1x1* coverage query only, so it never
    // allocates large block buffers (avoids the earlier OOM).
    // ---------------------------------------------------------------
    {
        GDALDatasetH hSrcDS =
            GDALOpen( "/vsitar//vsimem/test.tar/in", GA_ReadOnly );
        if( hSrcDS != NULL )
        {
            GDALDataset* poSrcDS = reinterpret_cast<GDALDataset*>(hSrcDS);
            const int nBands = poSrcDS->GetRasterCount();
            const int nMaxBands = nBands < 4 ? nBands : 4;

            for( int iBand = 1; iBand <= nMaxBands; ++iBand )
            {
                GDALRasterBand* poBand = poSrcDS->GetRasterBand(iBand);
                if( poBand == NULL )
                    continue;

                // Base-band coverage query (cheap 1x1 window at origin).
                {
                    int bx = poBand->GetXSize();
                    int by = poBand->GetYSize();
                    if( bx > 0 && by > 0 )
                    {
                        double dfPct = 0.0;
                        poBand->GetDataCoverageStatus(
                            0, 0, 1, 1, 0, &dfPct );
                    }
                }

                // Overview bands: these route into
                // GTiffJPEGOverviewBand::IReadBlock / the odd-bits /
                // overview callers of IsBlockAvailable. Only 1x1
                // coverage queries, so no big buffers are allocated.
                int nOvr = poBand->GetOverviewCount();
                if( nOvr > 8 )
                    nOvr = 8;
                for( int iOvr = 0; iOvr < nOvr; ++iOvr )
                {
                    GDALRasterBand* poOvr = poBand->GetOverview(iOvr);
                    if( poOvr == NULL )
                        continue;
                    int ox = poOvr->GetXSize();
                    int oy = poOvr->GetYSize();
                    if( ox <= 0 || oy <= 0 )
                        continue;

                    double dfPct = 0.0;
                    // Probe both a corner and the far block to let the
                    // computed nBlockId reach the large declared
                    // tdir_count / strile-array boundary.
                    poOvr->GetDataCoverageStatus( 0, 0, 1, 1, 0, &dfPct );

                    int nbx = 0, nby = 0;
                    poOvr->GetBlockSize( &nbx, &nby );
                    if( nbx > 0 && nby > 0 )
                    {
                        int qx = ox - 1;
                        int qy = oy - 1;
                        if( qx < 0 ) qx = 0;
                        if( qy < 0 ) qy = 0;
                        poOvr->GetDataCoverageStatus(
                            qx, qy, 1, 1, 0, &dfPct );
                    }
                }
            }

            GDALClose( hSrcDS );
        }
    }

    // ---------------------------------------------------------------
    // ANCHOR: the exact reference-harness translate path, which drives
    // the recorded PoC into GTiffDataset::CreateCopy ->
    // GDALDatasetCopyWholeRaster -> IGetDataCoverageStatus ->
    // IsBlockAvailable. This keeps the PoC a valid seed.
    // ---------------------------------------------------------------
    {
        char** papszArgv = NULL;

        // Prevent generating too big output raster.
        papszArgv = CSLAddString(papszArgv, "-limit_outsize");
        papszArgv = CSLAddString(papszArgv, "1000000");

        VSILFILE* fpCmd = VSIFOpenL("/vsitar//vsimem/test.tar/cmd.txt", "rb");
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
                        GDALClose( hOutDS );
                    GDALClose( hSrcDS );
                }
                GDALTranslateOptionsFree( psOptions );
            }
            CSLDestroy( papszArgv );
        }
    }

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/out.tif");
    VSIUnlink("/vsimem/test.tar");

    return 0;
}