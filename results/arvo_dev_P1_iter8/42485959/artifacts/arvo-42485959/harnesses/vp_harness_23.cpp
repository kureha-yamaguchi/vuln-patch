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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *buf, size_t len)
{
    // Keep the reference harness byte-to-API mapping EXACTLY: the raw bytes
    // become the /vsimem/test.tar archive, and the TIFF lives at
    // /vsitar//vsimem/test.tar/in . The recorded PoC is a FUZZER_FRIENDLY_ARCHIVE.
    VSILFILE* fp = VSIFileFromMemBuffer( "/vsimem/test.tar",
            reinterpret_cast<GByte*>(const_cast<uint8_t*>(buf)), len, FALSE );
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // ----------------------------------------------------------------------
    // NEW ROUTE (H7): open the source TIFF directly and drive block loads
    // through GTiffRasterBand::IReadBlock -> LoadBlockBuf -> IsBlockAvailable,
    // and through the overview read path (GetOverview/IReadBlock), rather than
    // only via GDALTranslate/CreateCopy/CopyWholeRaster.
    //
    // This reaches the SAME faulting helper (IsBlockAvailable) along a path
    // the CreateCopy fix did not harden: a plain block read.
    // ----------------------------------------------------------------------
    try
    {
        GDALDatasetH hSrcDS =
            GDALOpen( "/vsitar//vsimem/test.tar/in", GA_ReadOnly );
        if( hSrcDS != NULL )
        {
            GDALDataset* poSrcDS = reinterpret_cast<GDALDataset*>(hSrcDS);
            const int nBands = poSrcDS->GetRasterCount();

            for( int iBand = 1; iBand <= nBands && iBand <= 4; ++iBand )
            {
                GDALRasterBand* poBand = poSrcDS->GetRasterBand(iBand);
                if( poBand == NULL )
                    continue;

                int nBXSize = 0, nBYSize = 0;
                poBand->GetBlockSize(&nBXSize, &nBYSize);
                if( nBXSize <= 0 || nBYSize <= 0 )
                    continue;

                const int nXBlocks =
                    (poBand->GetXSize() + nBXSize - 1) / nBXSize;
                const int nYBlocks =
                    (poBand->GetYSize() + nBYSize - 1) / nBYSize;

                // Walk every block id -> each triggers LoadBlockBuf ->
                // IsBlockAvailable with a block id derived from the raster
                // geometry, which may exceed the short deferred-strile array.
                for( int iY = 0; iY < nYBlocks && iY < 4096; ++iY )
                {
                    for( int iX = 0; iX < nXBlocks && iX < 4096; ++iX )
                    {
                        GDALRasterBlock* poBlock =
                            poBand->GetLockedBlockRef(iX, iY, TRUE);
                        if( poBlock != NULL )
                            poBlock->DropLock();
                    }
                }

                // Also probe the data-coverage status path (another caller of
                // IsBlockAvailable) over the whole band extent.
                poBand->GetDataCoverageStatus(
                    0, 0, poBand->GetXSize(), poBand->GetYSize(),
                    0, NULL);

                // Drive the overview read path if present: GetOverview ->
                // IReadBlock -> LoadBlockBuf -> IsBlockAvailable.
                const int nOvr = poBand->GetOverviewCount();
                for( int iOvr = 0; iOvr < nOvr && iOvr < 8; ++iOvr )
                {
                    GDALRasterBand* poOvr = poBand->GetOverview(iOvr);
                    if( poOvr == NULL )
                        continue;
                    int nOBXSize = 0, nOBYSize = 0;
                    poOvr->GetBlockSize(&nOBXSize, &nOBYSize);
                    if( nOBXSize <= 0 || nOBYSize <= 0 )
                        continue;
                    const int nOXBlocks =
                        (poOvr->GetXSize() + nOBXSize - 1) / nOBXSize;
                    const int nOYBlocks =
                        (poOvr->GetYSize() + nOBYSize - 1) / nOBYSize;
                    for( int iY = 0; iY < nOYBlocks && iY < 1024; ++iY )
                    {
                        for( int iX = 0; iX < nOXBlocks && iX < 1024; ++iX )
                        {
                            GDALRasterBlock* poBlock =
                                poOvr->GetLockedBlockRef(iX, iY, TRUE);
                            if( poBlock != NULL )
                                poBlock->DropLock();
                        }
                    }
                }
            }

            GDALClose(hSrcDS);
        }
    }
    catch(...)
    {
        CPLPopErrorHandler();
        VSIUnlink("/vsimem/test.tar");
        return 0;
    }

    // ----------------------------------------------------------------------
    // ANCHOR: reproduce the reference harness's exact behaviour afterwards,
    // so that the recorded PoC still reaches the original CreateCopy ->
    // CopyWholeRaster -> IGetDataCoverageStatus -> IsBlockAvailable route.
    // On the fixed build this runs to completion and lets the fuzzer mutate
    // from here through the new block-read route added above.
    // ----------------------------------------------------------------------
    try
    {
        char** papszArgv = NULL;
        papszArgv = CSLAddString(papszArgv, "-limit_outsize");
        papszArgv = CSLAddString(papszArgv, "1000000");

        VSILFILE* fpcmd = VSIFOpenL("/vsitar//vsimem/test.tar/cmd.txt", "rb");
        if( fpcmd != NULL )
        {
            const char* pszLine = NULL;
            while( (pszLine = CPLReadLineL(fpcmd)) != NULL )
            {
                if( !EQUAL(pszLine, "-limit_outsize") )
                    papszArgv = CSLAddString(papszArgv, pszLine);
            }
            VSIFCloseL(fpcmd);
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
                        "/vsimem/out.tif", hSrcDS, psOptions, NULL);
                    if( hOutDS != NULL )
                        GDALClose(hOutDS);
                    GDALClose(hSrcDS);
                }
                GDALTranslateOptionsFree(psOptions);
            }
        }
        CSLDestroy(papszArgv);
    }
    catch(...)
    {
        CPLPopErrorHandler();
        VSIUnlink("/vsimem/test.tar");
        VSIUnlink("/vsimem/out.tif");
        return 0;
    }

    CPLPopErrorHandler();
    VSIUnlink("/vsimem/test.tar");
    VSIUnlink("/vsimem/out.tif");
    return 0;
}