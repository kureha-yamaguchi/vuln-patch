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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    // --- Exactly mirror the reference harness byte-to-API mapping for the PoC ---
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
                // === NEW ROUTE (H5): directly exercise the overview band read
                // path (GTiffJPEGOverviewBand::IReadBlock -> IsBlockAvailable)
                // and overview GetDataCoverageStatus before the translate call,
                // so on the fixed build the fuzzer explores this new region. ===
                GDALDataset* poSrcDS =
                    reinterpret_cast<GDALDataset*>(hSrcDS);
                const int nBands = poSrcDS->GetRasterCount();
                for( int iBand = 1; iBand <= nBands && iBand <= 4; ++iBand )
                {
                    GDALRasterBand* poBand = poSrcDS->GetRasterBand(iBand);
                    if( poBand == NULL )
                        continue;

                    // Walk internal overviews: GTiffJPEGOverviewBand lives on
                    // the overview chain of a JPEG-in-TIFF with overviews.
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

                        const int nXBlocks =
                            (poOvr->GetXSize() + nBXSize - 1) / nBXSize;
                        const int nYBlocks =
                            (poOvr->GetYSize() + nBYSize - 1) / nBYSize;

                        // Read a few blocks -> IReadBlock -> IsBlockAvailable.
                        for( int by = 0; by < nYBlocks && by < 4; ++by )
                        {
                            for( int bx = 0; bx < nXBlocks && bx < 4; ++bx )
                            {
                                GDALRasterBlock* poBlk =
                                    poOvr->GetLockedBlockRef(bx, by, FALSE);
                                if( poBlk != NULL )
                                    poBlk->DropLock();
                            }
                        }

                        // Also hit the coverage-status helper on the overview.
                        double dfPct = 0.0;
                        poOvr->GetDataCoverageStatus(
                            0, 0,
                            poOvr->GetXSize(), poOvr->GetYSize(),
                            0, &dfPct );
                    }

                    // Full-resolution coverage status too (IGetDataCoverageStatus).
                    double dfPct2 = 0.0;
                    poBand->GetDataCoverageStatus(
                        0, 0,
                        poBand->GetXSize(), poBand->GetYSize(),
                        0, &dfPct2 );
                }

                // === Reproduce the recorded crash route (translate/CreateCopy). ===
                GDALDatasetH hOutDS = GDALTranslate(
                    "/vsimem/out", hSrcDS, psOptions, NULL );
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
    VSIUnlink("/vsimem/out");

    return 0;
}