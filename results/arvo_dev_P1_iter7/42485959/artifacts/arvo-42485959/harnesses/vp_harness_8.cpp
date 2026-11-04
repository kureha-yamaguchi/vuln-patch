/******************************************************************************
 * GDAL translate fuzzer — H3 variant: drive GTiffOddBitsBand::IReadBlock
 * into GTiffDataset::IsBlockAvailable, while preserving the reference
 * harness's exact byte-to-API mapping so the recorded PoC still triggers.
 ****************************************************************************/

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

// Exploration route (H3): on the opened GTiff source dataset, exercise the
// read path -> IsBlockAvailable on every band. If the source is an odd-bits
// (NBITS) GTiff, GetRasterBand returns a GTiffOddBitsBand and ReadBlock
// drives GTiffOddBitsBand::IReadBlock, a distinct caller of IsBlockAvailable
// from the PoC's IGetDataCoverageStatus. We also probe GetDataCoverageStatus
// for good measure. All work is bounded so the harness itself never OOMs.
static void ExploreOddBitsReadPath(GDALDatasetH hSrcDS)
{
    if( hSrcDS == NULL )
        return;

    GDALDataset* poSrcDS = reinterpret_cast<GDALDataset*>(hSrcDS);
    const int nBands = poSrcDS->GetRasterCount();
    if( nBands <= 0 )
        return;

    const int nXSize = poSrcDS->GetRasterXSize();
    const int nYSize = poSrcDS->GetRasterYSize();
    if( nXSize <= 0 || nYSize <= 0 )
        return;

    // Cap the number of bands we touch to keep per-input work tiny.
    const int nBandsToTouch = (nBands < 4) ? nBands : 4;

    for( int iBand = 1; iBand <= nBandsToTouch; ++iBand )
    {
        GDALRasterBand* poBand = poSrcDS->GetRasterBand(iBand);
        if( poBand == NULL )
            continue;

        int nBXSize = 0, nBYSize = 0;
        poBand->GetBlockSize(&nBXSize, &nBYSize);
        if( nBXSize <= 0 || nBYSize <= 0 )
            continue;

        const int nBlocksX = (nXSize + nBXSize - 1) / nBXSize;
        const int nBlocksY = (nYSize + nBYSize - 1) / nBYSize;
        if( nBlocksX <= 0 || nBlocksY <= 0 )
            continue;

        // Hard bound on total block reads per band to avoid allocation churn.
        // The overflow in IsBlockAvailable is indexed by nBlockId, which is
        // monotonically increasing as we scan blocks; the first few blocks
        // already exercise the tdir_count-vs-array-size comparison.
        const int kMaxBlocks = 64;
        int nDone = 0;

        for( int iBY = 0; iBY < nBlocksY && nDone < kMaxBlocks; ++iBY )
        {
            for( int iBX = 0; iBX < nBlocksX && nDone < kMaxBlocks; ++iBX )
            {
                // ReadBlock drives IReadBlock (GTiffOddBitsBand::IReadBlock
                // for odd-bits GTiff) which calls IsBlockAvailable with an
                // nBlockId derived from block geometry.
                GDALRasterBlock* poBlock =
                    poBand->GetLockedBlockRef(iBX, iBY, /*bJustInitialize=*/FALSE);
                if( poBlock != NULL )
                    poBlock->DropLock();
                ++nDone;
            }
        }

        // Also drive the coverage-status entry point once (bounded region),
        // which is yet another caller of IsBlockAvailable.
        const int nQX = (nXSize < 256) ? nXSize : 256;
        const int nQY = (nYSize < 256) ? nYSize : 256;
        poBand->GetDataCoverageStatus(0, 0, nQX, nQY, 0, NULL);
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *buf, size_t len)
{
    // ---- Preserve the reference harness's exact byte-to-API mapping. ----
    VSILFILE* fp = VSIFileFromMemBuffer( "/vsimem/test.tar",
            reinterpret_cast<GByte*>(const_cast<uint8_t*>(buf)), len, FALSE );
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    char** papszArgv = NULL;

    // Prevent generating too big output raster.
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
                // ---- EXPLORATION (H3): drive the odd-bits read path into
                //      IsBlockAvailable BEFORE the anchored CreateCopy, so on
                //      the fixed build (where the known crash is gone) the
                //      fuzzer continues exploring this route. ----
                ExploreOddBitsReadPath(hSrcDS);

                // ---- ANCHOR: the reference CreateCopy/translate pipeline.
                //      This is GDALTranslate -> GDALCreateCopy ->
                //      GTiffDataset::CreateCopy -> GDALDatasetCopyWholeRaster
                //      -> IGetDataCoverageStatus -> IsBlockAvailable. ----
                GDALDatasetH hOutDS = GDALTranslate(
                    "/vsimem/out.tif", hSrcDS, psOptions, NULL);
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
    VSIUnlink("/vsimem/out.tif");

    return 0;
}