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

static void DoInit()
{
    static bool bInit = false;
    if( bInit )
        return;
    bInit = true;
    CPLSetConfigOption("CPL_TMPDIR", "/tmp");
    CPLSetConfigOption("DISABLE_OPEN_REAL_NETCDF_FILES", "YES");
    CPLSetConfigOption("GDAL_PDF_RENDERING_OPTIONS", "RASTER,VECTOR");
    CPLSetConfigOption("GDAL_WMS_ABORT_CURL_REQUEST", "YES");
    // Keep GDAL block cache tiny so block reads can't drive the harness into OOM.
    CPLSetConfigOption("GDAL_CACHEMAX", "8");
    GDALAllRegister();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    DoInit();

    // --- Keep the reference harness byte->API mapping EXACTLY ---
    VSILFILE* fp = VSIFileFromMemBuffer( "/vsimem/test.tar",
            reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
            size, FALSE );
    if( fp )
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // ------------------------------------------------------------------
    // NEW ROUTE (H4): before the anchored GDALTranslate/CreateCopy path,
    // open the source directly and drive the GTiff overview / JPEG-overview
    // band read path -> GTiff*Band::IReadBlock -> GTiffDataset::IsBlockAvailable.
    // This exercises callers of IsBlockAvailable that the createcopy/coverage
    // route does not: the per-band (and overview-band) IReadBlock sites.
    // We bound work carefully so the harness itself never OOMs:
    //   * tiny GDAL cache (set above)
    //   * only read a handful of blocks
    //   * skip rasters whose block geometry is implausibly large
    // ------------------------------------------------------------------
    {
        GDALDatasetH hSrcDS =
            GDALOpen( "/vsitar//vsimem/test.tar/in", GA_ReadOnly );
        if( hSrcDS != nullptr )
        {
            GDALDataset* poDS = reinterpret_cast<GDALDataset*>(hSrcDS);
            const int nBands = poDS->GetRasterCount();
            const int nMaxBands = nBands < 3 ? nBands : 3;

            for( int iBand = 1; iBand <= nMaxBands; ++iBand )
            {
                GDALRasterBand* poBand = poDS->GetRasterBand(iBand);
                if( poBand == nullptr )
                    continue;

                int nBXSize = 0, nBYSize = 0;
                poBand->GetBlockSize(&nBXSize, &nBYSize);

                // Guard against absurd block sizes that would make a single
                // RasterBlock allocation huge (harness-caused OOM, not a bug).
                if( nBXSize <= 0 || nBYSize <= 0 )
                    continue;
                const double dfBlockBytes =
                    static_cast<double>(nBXSize) * nBYSize *
                    GDALGetDataTypeSizeBytes(poBand->GetRasterDataType());
                if( dfBlockBytes > 4.0 * 1024 * 1024 )
                    continue;

                const int nBlocksX =
                    (poBand->GetXSize() + nBXSize - 1) / nBXSize;
                const int nBlocksY =
                    (poBand->GetYSize() + nBYSize - 1) / nBYSize;
                if( nBlocksX <= 0 || nBlocksY <= 0 )
                    continue;

                // Read just a couple of blocks on the base band: drives
                // GTiffRasterBand/GTiffOddBitsBand::IReadBlock ->
                // IsBlockAvailable with an nBlockId from block geometry.
                for( int by = 0; by < nBlocksY && by < 2; ++by )
                {
                    for( int bx = 0; bx < nBlocksX && bx < 2; ++bx )
                    {
                        GDALRasterBlock* poBlock =
                            poBand->GetLockedBlockRef(bx, by, FALSE);
                        if( poBlock )
                            poBlock->DropLock();
                    }
                }

                // Overview bands: for COMPRESSION=JPEG GTiff these are
                // GTiffJPEGOverviewBand, whose IReadBlock calls IsBlockAvailable
                // along a path the coverage/createcopy route never takes.
                const int nOvr = poBand->GetOverviewCount();
                const int nMaxOvr = nOvr < 2 ? nOvr : 2;
                for( int iOvr = 0; iOvr < nMaxOvr; ++iOvr )
                {
                    GDALRasterBand* poOvr = poBand->GetOverview(iOvr);
                    if( poOvr == nullptr )
                        continue;

                    int nOBX = 0, nOBY = 0;
                    poOvr->GetBlockSize(&nOBX, &nOBY);
                    if( nOBX <= 0 || nOBY <= 0 )
                        continue;
                    const double dfOvrBlockBytes =
                        static_cast<double>(nOBX) * nOBY *
                        GDALGetDataTypeSizeBytes(poOvr->GetRasterDataType());
                    if( dfOvrBlockBytes > 4.0 * 1024 * 1024 )
                        continue;

                    const int nOBlocksX =
                        (poOvr->GetXSize() + nOBX - 1) / nOBX;
                    const int nOBlocksY =
                        (poOvr->GetYSize() + nOBY - 1) / nOBY;
                    if( nOBlocksX <= 0 || nOBlocksY <= 0 )
                        continue;

                    for( int by = 0; by < nOBlocksY && by < 2; ++by )
                    {
                        for( int bx = 0; bx < nOBlocksX && bx < 2; ++bx )
                        {
                            // This is the H4 site: GTiffJPEGOverviewBand::IReadBlock
                            GDALRasterBlock* poBlock =
                                poOvr->GetLockedBlockRef(bx, by, FALSE);
                            if( poBlock )
                                poBlock->DropLock();
                        }
                    }
                }
            }

            GDALClose(hSrcDS);
        }
    }

    // ------------------------------------------------------------------
    // ANCHOR: reproduce the reference harness's GDALTranslate flow so the
    // recorded PoC still drives the known IsBlockAvailable overflow along
    // CreateCopy -> GDALDatasetCopyWholeRaster -> IGetDataCoverageStatus.
    // Byte->API mapping identical to the reference harness.
    // ------------------------------------------------------------------
    {
        char** papszArgv = nullptr;
        papszArgv = CSLAddString(papszArgv, "-limit_outsize");
        papszArgv = CSLAddString(papszArgv, "1000000");

        VSILFILE* fpCmd = VSIFOpenL("/vsitar//vsimem/test.tar/cmd.txt", "rb");
        if( fpCmd != nullptr )
        {
            const char* pszLine = nullptr;
            while( (pszLine = CPLReadLineL(fpCmd)) != nullptr )
            {
                if( !EQUAL(pszLine, "-limit_outsize") )
                    papszArgv = CSLAddString(papszArgv, pszLine);
            }
            VSIFCloseL(fpCmd);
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
                    GDALDatasetH hOutDS = GDALTranslate(
                        "/vsimem/out.tif", hSrcDS, psOptions, nullptr );
                    if( hOutDS != nullptr )
                        GDALClose(hOutDS);
                    GDALClose(hSrcDS);
                }
                GDALTranslateOptionsFree(psOptions);
            }
            CSLDestroy(papszArgv);
        }
    }

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/out.tif");
    VSIUnlink("/vsimem/test.tar");

    return 0;
}