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
    static bool bInit = false;
    if( !bInit )
    {
        CPLSetConfigOption("CPL_TMPDIR", "/tmp");
        CPLSetConfigOption("GDAL_WMS_ABORT_CURL_REQUEST", "YES");
        CPLSetConfigOption("GDAL_PDF_RENDERING_OPTIONS", "RASTER,VECTOR");
        GDALAllRegister();
        bInit = true;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    // Keep the reference harness's byte-to-API mapping EXACTLY: the whole
    // (data,size) buffer is the tar container, members "cmd.txt" and "in".
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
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
                // ---- EXPLORATION (H2): drive the same parsed source state
                // directly into the per-band read path.  For a GTiff with an
                // odd bit depth this reaches GTiffOddBitsBand::IReadBlock,
                // which calls GTiffDataset::IsBlockAvailable(nBlockId) with a
                // block id derived from the block grid, indexing the possibly
                // too-short deferred-strile strip arrays.
                GDALDataset* poSrcDS =
                    reinterpret_cast<GDALDataset*>(hSrcDS);
                const int nBands = poSrcDS->GetRasterCount();
                for( int iBand = 1; iBand <= nBands && iBand <= 8; ++iBand )
                {
                    GDALRasterBand* poBand = poSrcDS->GetRasterBand(iBand);
                    if( poBand == NULL )
                        continue;

                    int nBXSize = 0;
                    int nBYSize = 0;
                    poBand->GetBlockSize(&nBXSize, &nBYSize);
                    if( nBXSize <= 0 || nBYSize <= 0 )
                        continue;

                    const int nXBlocks =
                        (poBand->GetXSize() + nBXSize - 1) / nBXSize;
                    const int nYBlocks =
                        (poBand->GetYSize() + nBYSize - 1) / nBYSize;

                    // Cap the amount of per-input work; we only need to touch
                    // enough blocks to drive IsBlockAvailable along this path.
                    int nTouched = 0;
                    for( int iy = 0; iy < nYBlocks && nTouched < 64; ++iy )
                    {
                        for( int ix = 0; ix < nXBlocks && nTouched < 64;
                             ++ix )
                        {
                            GDALRasterBlock* poBlock =
                                poBand->GetLockedBlockRef(ix, iy, TRUE);
                            if( poBlock != NULL )
                                poBlock->DropLock();
                            ++nTouched;
                        }
                    }

                    // Also exercise the data-coverage-status route (the exact
                    // crash frame IGetDataCoverageStatus -> IsBlockAvailable)
                    // over a small window, which is reachable publicly.
                    double dfDataPct = 0.0;
                    int nW = poBand->GetXSize();
                    int nH = poBand->GetYSize();
                    if( nW > 0 && nH > 0 )
                    {
                        if( nW > 256 ) nW = 256;
                        if( nH > 256 ) nH = 256;
                        poBand->GetDataCoverageStatus(0, 0, nW, nH, 0,
                                                      &dfDataPct);
                    }
                }

                // ---- ANCHOR: the recorded-PoC route.  Translate the source
                // into a GTiff via CreateCopy, which runs
                // GDALDatasetCopyWholeRaster -> IGetDataCoverageStatus ->
                // IsBlockAvailable exactly as the original crash did.
                int bUsageError = FALSE;
                GDALDatasetH hOutDS = GDALTranslate(
                    "/vsimem/out.tif", hSrcDS, psOptions, &bUsageError );
                if( hOutDS != NULL )
                    GDALClose(hOutDS);

                GDALClose(hSrcDS);
            }
            GDALTranslateOptionsFree(psOptions);
        }
        CSLDestroy(papszArgv);
    }

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/out.tif");
    VSIUnlink("/vsimem/test.tar");

    return 0;
}