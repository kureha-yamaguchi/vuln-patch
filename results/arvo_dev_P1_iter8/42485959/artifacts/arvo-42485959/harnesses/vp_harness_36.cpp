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

    // Keep the reference harness byte-to-API mapping EXACTLY: the whole
    // (data,size) buffer is the tar archive, and the source raster is the
    // "in" member opened via /vsitar.
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        size, FALSE );
    if( fp == NULL )
        return 0;
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hSrcDS = NULL;
    try
    {
        hSrcDS = GDALOpen( "/vsitar//vsimem/test.tar/in", GA_ReadOnly );
    }
    catch(...)
    {
        hSrcDS = NULL;
    }

    if( hSrcDS != NULL )
    {
        GDALDataset* poSrcDS = reinterpret_cast<GDALDataset*>(hSrcDS);

        // ---------------------------------------------------------------
        // NEW ROUTE (H2): drive the odd-bits / direct block-read path.
        //
        // Instead of only running GDALTranslate -> CopyWholeRaster (which
        // reaches IsBlockAvailable via IGetDataCoverageStatus), we read raster
        // blocks directly. GTiffOddBitsBand::IReadBlock (and the normal
        // GTiffRasterBand::IReadBlock) both call IsBlockAvailable(nBlockId)
        // with a block id derived from the block coordinates, indexing the
        // deferred-strile strip arrays. A source TIFF with an odd/non-standard
        // BitsPerSample (NBITS) takes the GTiffOddBitsBand branch, so this
        // exercises a path no accepted harness touches.
        // ---------------------------------------------------------------
        try
        {
            const int nBands = poSrcDS->GetRasterCount();
            for( int iBand = 1; iBand <= nBands && iBand <= 8; ++iBand )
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

                if( nXBlocks <= 0 || nYBlocks <= 0 )
                    continue;

                // Cap total work so the fuzzer stays fast, but still walk a
                // 2D range of block ids so a short deferred-strile array can be
                // indexed out of bounds via IReadBlock -> IsBlockAvailable.
                const int kMaxBlocks = 4096;
                int nDone = 0;
                for( int iY = 0; iY < nYBlocks && nDone < kMaxBlocks; ++iY )
                {
                    for( int iX = 0; iX < nXBlocks && nDone < kMaxBlocks; ++iX )
                    {
                        ++nDone;
                        GDALRasterBlock* poBlock =
                            poBand->GetLockedBlockRef(iX, iY, FALSE);
                        if( poBlock != NULL )
                            poBlock->DropLock();
                    }
                }

                // Also probe the data-coverage-status path directly (this is
                // the exact frame above IsBlockAvailable in the crash stack),
                // over the whole raster window, feeding block ids straight in.
                if( poBand->GetXSize() > 0 && poBand->GetYSize() > 0 )
                {
                    double dfPct = 0.0;
                    CPL_IGNORE_RET_VAL(
                        poBand->GetDataCoverageStatus(
                            0, 0, poBand->GetXSize(), poBand->GetYSize(),
                            0, &dfPct) );
                }
            }
        }
        catch(...)
        {
            // fall through to cleanup; an exception here is not a finding.
        }

        // ---------------------------------------------------------------
        // Also keep the original CopyWholeRaster route alive so the recorded
        // PoC still reaches the anchored IsBlockAvailable crash site, using
        // the same translate-based driving the reference harness uses.
        // Build minimal args from the archive's cmd.txt if present, exactly
        // like the reference harness does.
        // ---------------------------------------------------------------
        char** papszArgv = NULL;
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
            GDALTranslateOptions* psOptions = NULL;
            try
            {
                psOptions = GDALTranslateOptionsNew(papszArgv, NULL);
            }
            catch(...)
            {
                psOptions = NULL;
            }

            if( psOptions != NULL )
            {
                try
                {
                    GDALDatasetH hOutDS = GDALTranslate(
                        "/vsimem/out.tif", hSrcDS, psOptions, NULL);
                    if( hOutDS != NULL )
                        GDALClose(hOutDS);
                }
                catch(...)
                {
                    // not a finding
                }
                GDALTranslateOptionsFree(psOptions);
            }
            CSLDestroy(papszArgv);
        }

        try
        {
            GDALClose(hSrcDS);
        }
        catch(...)
        {
        }
    }

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/out.tif");
    VSIUnlink("/vsimem/test.tar");

    return 0;
}