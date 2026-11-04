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
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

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

static bool g_init = false;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if( !g_init )
    {
        // Mirror the reference harness's init in case Initialize wasn't invoked.
        GDALAllRegister();
        g_init = true;
    }

    // Keep the reference harness's byte-to-API mapping EXACTLY: the whole
    // input becomes the in-memory tar archive.
    VSILFILE* fp = VSIFileFromMemBuffer( "/vsimem/test.tar",
            reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)), size, FALSE );
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // ---------------------------------------------------------------------
    // NEW ROUTE (H6): open the crafted TIFF read-only and drive the general
    // read path (GetLockedBlockRef -> LoadBlockBuf -> IsBlockAvailable) for
    // every block id of every band. This exercises IsBlockAvailable via a
    // route (block reads) that the CreateCopy fix did not cover, letting the
    // deferred-strile / undersized-strip-array assumption be violated along
    // a DIFFERENT caller chain than the PoC's CopyWholeRaster path.
    // We do this BEFORE the anchored GDALTranslate call, so on the fixed
    // build (where the CreateCopy crash is gone) this route still runs and
    // the fuzzer can explore from here.
    // ---------------------------------------------------------------------
    {
        GDALDatasetH hProbeDS =
            GDALOpen( "/vsitar//vsimem/test.tar/in", GA_ReadOnly );
        if( hProbeDS != nullptr )
        {
            GDALDataset* poDS = reinterpret_cast<GDALDataset*>(hProbeDS);
            const int nBands = poDS->GetRasterCount();
            const int nXSize = poDS->GetRasterXSize();
            const int nYSize = poDS->GetRasterYSize();

            // Guard against absurd iteration counts so each input stays fast.
            const long kMaxBlocks = 4096;

            for( int iBand = 1; iBand <= nBands && iBand <= 8; ++iBand )
            {
                GDALRasterBand* poBand = poDS->GetRasterBand(iBand);
                if( poBand == nullptr )
                    continue;

                int nBXS = 0, nBYS = 0;
                poBand->GetBlockSize(&nBXS, &nBYS);
                if( nBXS <= 0 || nBYS <= 0 )
                    continue;

                const int nBlocksPerRow = (nXSize + nBXS - 1) / nBXS;
                const int nBlocksPerCol = (nYSize + nBYS - 1) / nBYS;
                if( nBlocksPerRow <= 0 || nBlocksPerCol <= 0 )
                    continue;

                long nTotal =
                    static_cast<long>(nBlocksPerRow) * nBlocksPerCol;
                if( nTotal > kMaxBlocks )
                    nTotal = kMaxBlocks;

                // First probe data-coverage status, which routes through
                // IGetDataCoverageStatus -> IsBlockAvailable directly, then
                // force an actual block load through GetLockedBlockRef which
                // takes the LoadBlockBuf path -> IsBlockAvailable.
                for( int iYBlock = 0;
                     iYBlock < nBlocksPerCol &&
                     (static_cast<long>(iYBlock) * nBlocksPerRow) < kMaxBlocks;
                     ++iYBlock )
                {
                    for( int iXBlock = 0; iXBlock < nBlocksPerRow; ++iXBlock )
                    {
                        long nSeen =
                            static_cast<long>(iYBlock) * nBlocksPerRow + iXBlock;
                        if( nSeen >= kMaxBlocks )
                            break;

                        // Route A: coverage status (direct IsBlockAvailable).
                        {
                            const int nXOff = iXBlock * nBXS;
                            const int nYOff = iYBlock * nBYS;
                            int nW = nBXS;
                            int nH = nBYS;
                            if( nXOff + nW > nXSize ) nW = nXSize - nXOff;
                            if( nYOff + nH > nYSize ) nH = nYSize - nYOff;
                            if( nW > 0 && nH > 0 )
                            {
                                double dfPct = 0.0;
                                poBand->GetDataCoverageStatus(
                                    nXOff, nYOff, nW, nH, 0, &dfPct);
                            }
                        }

                        // Route B: force the block into the cache, exercising
                        // LoadBlockBuf -> IsBlockAvailable (the assigned H6
                        // site). Do not free what the library owns; use the
                        // lock/unlock pair.
                        GDALRasterBlock* poBlock =
                            poBand->GetLockedBlockRef(iXBlock, iYBlock, FALSE);
                        if( poBlock != nullptr )
                        {
                            poBlock->DropLock();
                        }
                    }
                }
            }

            GDALClose(hProbeDS);
        }
    }

    // ---------------------------------------------------------------------
    // ANCHOR: reproduce the reference harness's exact flow so the recorded
    // PoC still reaches the original IsBlockAvailable crash site via
    // GDALTranslate -> CreateCopy -> CopyWholeRaster -> IGetDataCoverageStatus.
    // ---------------------------------------------------------------------
    char** papszArgv = nullptr;
    papszArgv = CSLAddString(papszArgv, "-limit_outsize");
    papszArgv = CSLAddString(papszArgv, "1000000");

    fp = VSIFOpenL("/vsitar//vsimem/test.tar/cmd.txt", "rb");
    if( fp != nullptr )
    {
        const char* pszLine = nullptr;
        while( (pszLine = CPLReadLineL(fp)) != nullptr )
        {
            if( !EQUAL(pszLine, "-limit_outsize") )
                papszArgv = CSLAddString(papszArgv, pszLine);
        }
        VSIFCloseL(fp);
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
                    "/vsimem/out.tif", hSrcDS, psOptions, nullptr);
                if( hOutDS != nullptr )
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