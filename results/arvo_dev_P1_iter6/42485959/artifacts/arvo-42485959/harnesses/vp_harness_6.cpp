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
        GDALAllRegister();
        bInit = true;
    }
}

// Exercise the deferred-strile indexing path through overview and
// data-coverage-status queries, which call GTiffDataset::IsBlockAvailable
// without the CreateCopy route.
static void ProbeDataset(GDALDatasetH hDS)
{
    if( hDS == NULL )
        return;

    GDALDataset* poDS = reinterpret_cast<GDALDataset*>(hDS);
    const int nBands = poDS->GetRasterCount();

    for( int iBand = 1; iBand <= nBands && iBand <= 8; ++iBand )
    {
        GDALRasterBand* poBand = poDS->GetRasterBand(iBand);
        if( poBand == NULL )
            continue;

        // Route 1: IGetDataCoverageStatus -> IsBlockAvailable over the whole band.
        {
            double dfPct = 0.0;
            int nXSize = poBand->GetXSize();
            int nYSize = poBand->GetYSize();
            if( nXSize > 0 && nYSize > 0 )
            {
                poBand->GetDataCoverageStatus(0, 0, nXSize, nYSize,
                                              GDAL_DATA_COVERAGE_STATUS_DATA,
                                              &dfPct);
            }
        }

        // Route 2: GetMetadataItem BLOCK_OFFSET / BLOCK_SIZE -> IsBlockAvailable.
        {
            int nBXSize = 0, nBYSize = 0;
            poBand->GetBlockSize(&nBXSize, &nBYSize);
            if( nBXSize > 0 && nBYSize > 0 )
            {
                int nXBlocks =
                    (poBand->GetXSize() + nBXSize - 1) / nBXSize;
                int nYBlocks =
                    (poBand->GetYSize() + nBYSize - 1) / nBYSize;
                for( int by = 0; by < nYBlocks && by < 4; ++by )
                {
                    for( int bx = 0; bx < nXBlocks && bx < 4; ++bx )
                    {
                        const char* pszItem =
                            CPLSPrintf("BLOCK_OFFSET_%d_%d", bx, by);
                        poBand->GetMetadataItem(pszItem, "TIFF");
                        const char* pszItem2 =
                            CPLSPrintf("BLOCK_SIZE_%d_%d", bx, by);
                        poBand->GetMetadataItem(pszItem2, "TIFF");
                    }
                }
            }
        }

        // Route 3 (the assigned H4 path): read overview band blocks, which goes
        // through GTiffJPEGOverviewBand::IReadBlock / GTiffRasterBand::IReadBlock
        // -> IsBlockAvailable -> indexing of deferred strip arrays.
        const int nOvr = poBand->GetOverviewCount();
        for( int iOvr = 0; iOvr < nOvr && iOvr < 8; ++iOvr )
        {
            GDALRasterBand* poOvr = poBand->GetOverview(iOvr);
            if( poOvr == NULL )
                continue;
            int nBXSize = 0, nBYSize = 0;
            poOvr->GetBlockSize(&nBXSize, &nBYSize);
            if( nBXSize <= 0 || nBYSize <= 0 )
                continue;
            if( (GIntBig)nBXSize * nBYSize > 64 * 1024 * 1024 )
                continue;

            int nXBlocks =
                (poOvr->GetXSize() + nBXSize - 1) / nBXSize;
            int nYBlocks =
                (poOvr->GetYSize() + nBYSize - 1) / nBYSize;
            for( int by = 0; by < nYBlocks && by < 8; ++by )
            {
                for( int bx = 0; bx < nXBlocks && bx < 8; ++bx )
                {
                    // ReadBlock drives IsBlockAvailable through the overview
                    // band's IReadBlock, indexing the deferred strip arrays.
                    CPLErr eErr = poOvr->ReadBlock(bx, by, NULL);
                    (void)eErr;
                    poOvr->FlushBlock(bx, by, FALSE);
                }
            }

            // Also the data-coverage-status on overviews.
            double dfPct = 0.0;
            if( poOvr->GetXSize() > 0 && poOvr->GetYSize() > 0 )
            {
                poOvr->GetDataCoverageStatus(0, 0, poOvr->GetXSize(),
                                             poOvr->GetYSize(),
                                             GDAL_DATA_COVERAGE_STATUS_DATA,
                                             &dfPct);
            }
        }

        // Route 4: direct ReadBlock on the main band as well.
        {
            int nBXSize = 0, nBYSize = 0;
            poBand->GetBlockSize(&nBXSize, &nBYSize);
            if( nBXSize > 0 && nBYSize > 0 &&
                (GIntBig)nBXSize * nBYSize <= 64 * 1024 * 1024 )
            {
                int nXBlocks =
                    (poBand->GetXSize() + nBXSize - 1) / nBXSize;
                int nYBlocks =
                    (poBand->GetYSize() + nBYSize - 1) / nBYSize;
                for( int by = 0; by < nYBlocks && by < 8; ++by )
                {
                    for( int bx = 0; bx < nXBlocks && bx < 8; ++bx )
                    {
                        CPLErr eErr = poBand->ReadBlock(bx, by, NULL);
                        (void)eErr;
                        poBand->FlushBlock(bx, by, FALSE);
                    }
                }
            }
        }
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    // Reproduce the reference harness's byte-to-API mapping EXACTLY so the
    // recorded PoC reaches the API the same way.
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)), size, FALSE);
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // --- NEW ROUTE: open the source TIFF directly, read-only, and drive the
    //     deferred-strile indexing through overview / coverage / block-read
    //     paths that GDALTranslate's CreateCopy route does not take. This runs
    //     BEFORE the translate call so that on the fixed build (where the known
    //     crash is gone) the fuzzer explores this route from here. ---
    {
        GDALDatasetH hSrcDS =
            GDALOpen("/vsitar//vsimem/test.tar/in", GA_ReadOnly);
        if( hSrcDS != NULL )
        {
            ProbeDataset(hSrcDS);
            GDALClose(hSrcDS);
        }
    }

    // --- Keep the reference harness's translate route intact so the PoC still
    //     reaches IsBlockAvailable via CreateCopy -> CopyWholeRaster. ---
    {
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

        if( papszArgv != NULL )
        {
            GDALTranslateOptions* psOptions =
                GDALTranslateOptionsNew(papszArgv, NULL);
            if( psOptions )
            {
                GDALDatasetH hSrcDS =
                    GDALOpen("/vsitar//vsimem/test.tar/in", GA_ReadOnly);
                if( hSrcDS != NULL )
                {
                    int bUsageError = FALSE;
                    GDALDatasetH hOutDS =
                        GDALTranslate("/vsimem/out", hSrcDS, psOptions,
                                      &bUsageError);
                    if( hOutDS != NULL )
                        GDALClose(hOutDS);
                    GDALClose(hSrcDS);
                    VSIUnlink("/vsimem/out");
                }
                GDALTranslateOptionsFree(psOptions);
            }
        }
        CSLDestroy(papszArgv);
    }

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/test.tar");

    return 0;
}