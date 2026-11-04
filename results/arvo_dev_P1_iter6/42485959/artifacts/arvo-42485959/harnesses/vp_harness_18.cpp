/******************************************************************************
 * GDAL fuzz harness — H1: GTiffRasterBand::IReadBlock
 *
 * Root cause: GTiffDataset::IsBlockAvailable trusts that the deferred-strile
 * strip arrays (td_stripoffset/td_stripbytecount, sized from td_nstrips and
 * the reallocated nStripArrayAlloc) stay consistent with the tag counts and
 * the block id derived from raster/block geometry. A crafted TIFF where
 * td_nstrips and the realloc sizing disagree with the real allocation lets
 * IsBlockAvailable index past the heap buffer.
 *
 * The PoC reaches IsBlockAvailable through CreateCopy ->
 * GDALDatasetCopyWholeRaster -> IGetDataCoverageStatus. This harness takes a
 * DIFFERENT route into the same site: it opens the same crafted TIFF and
 * drives the READ path (GDALRasterIO / ReadBlock), which calls
 * GTiffRasterBand::IReadBlock -> IsBlockAvailable, indexing the same
 * possibly-undersized arrays.
 *
 * Byte-to-API mapping is kept IDENTICAL to the reference harness: the whole
 * (data,size) buffer becomes /vsimem/test.tar, read as a FUZZER_FRIENDLY_
 * ARCHIVE, opened at /vsitar//vsimem/test.tar/in. We additionally honour the
 * cmd.txt contents to shape GDALTranslate exactly as the reference does, so
 * the recorded PoC still crashes along its own path, and we ALSO exercise the
 * read path before invoking GDALTranslate so the fixed build gets explored.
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

// Drive the TIFF read path (IReadBlock -> IsBlockAvailable) over the whole
// image. This is the NEW route H1 opens: ReadBlock / RasterIO rather than
// CreateCopy / CopyWholeRaster.
static void ExerciseReadPath()
{
    GDALDatasetH hSrcDS = GDALOpen( "/vsitar//vsimem/test.tar/in", GA_ReadOnly );
    if( hSrcDS == NULL )
        return;

    GDALDataset* poSrcDS = reinterpret_cast<GDALDataset*>(hSrcDS);
    const int nBands = poSrcDS->GetRasterCount();
    const int nXSize = poSrcDS->GetRasterXSize();
    const int nYSize = poSrcDS->GetRasterYSize();

    // Bail on absurd geometry so we stay fast, but DO NOT clamp the fields
    // that control the vulnerable index (strip/block geometry). The crafted
    // TIFF retains whatever ImageLength/RowsPerStrip/tag-counts it carries.
    if( nBands >= 1 && nXSize > 0 && nYSize > 0 &&
        static_cast<int64_t>(nXSize) * nYSize < 16 * 1024 * 1024 )
    {
        for( int iBand = 1; iBand <= nBands && iBand <= 4; ++iBand )
        {
            GDALRasterBand* poBand = poSrcDS->GetRasterBand(iBand);
            if( poBand == NULL )
                continue;

            int nBlockXSize = 0;
            int nBlockYSize = 0;
            poBand->GetBlockSize(&nBlockXSize, &nBlockYSize);
            if( nBlockXSize <= 0 || nBlockYSize <= 0 )
                continue;

            const int nBlocksPerRow =
                (nXSize + nBlockXSize - 1) / nBlockXSize;
            const int nBlocksPerCol =
                (nYSize + nBlockYSize - 1) / nBlockYSize;

            // Walk every block id: this drives GTiffRasterBand::IReadBlock,
            // whose IsBlockAvailable(nBlockId,...) indexes the strip arrays.
            for( int iY = 0; iY < nBlocksPerCol; ++iY )
            {
                for( int iX = 0; iX < nBlocksPerRow; ++iX )
                {
                    GDALRasterBlock* poBlock =
                        poBand->GetLockedBlockRef(iX, iY, FALSE);
                    if( poBlock != NULL )
                        poBlock->DropLock();
                }
            }

            // Also hit the data-coverage status path (IGetDataCoverageStatus
            // -> IsBlockAvailable), which is how the PoC originally arrives.
            double dfPct = 0.0;
            poBand->GetDataCoverageStatus(0, 0, nXSize, nYSize, 0, &dfPct);
        }

        // And a whole-image RasterIO through the generic read machinery.
        GDALRasterBand* poBand = poSrcDS->GetRasterBand(1);
        if( poBand != NULL )
        {
            const GDALDataType eDT = poBand->GetRasterDataType();
            const int nDTSize = GDALGetDataTypeSizeBytes(eDT);
            const int nBufX = (nXSize > 256) ? 256 : nXSize;
            const int nBufY = (nYSize > 256) ? 256 : nYSize;
            if( nDTSize > 0 && nBufX > 0 && nBufY > 0 )
            {
                const size_t nBufBytes =
                    static_cast<size_t>(nBufX) * nBufY * nDTSize;
                void* pBuf = VSIMalloc(nBufBytes);
                if( pBuf != NULL )
                {
                    poBand->RasterIO(GF_Read, 0, 0, nXSize, nYSize,
                                     pBuf, nBufX, nBufY, eDT, 0, 0, NULL);
                    VSIFree(pBuf);
                }
            }
        }
    }

    GDALClose(hSrcDS);
}

// Re-run the reference harness's exact GDALTranslate path so the recorded PoC
// still crashes at its own site and the byte-to-API mapping is preserved.
static void ExerciseTranslatePath()
{
    char** papszArgv = NULL;
    papszArgv = CSLAddString(papszArgv, "-limit_outsize");
    papszArgv = CSLAddString(papszArgv, "1000000");

    VSILFILE* fp = VSIFOpenL("/vsitar//vsimem/test.tar/cmd.txt", "rb");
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
                int bUsageError = FALSE;
                GDALDatasetH hOutDS = GDALTranslate(
                    "/vsimem/out", hSrcDS, psOptions, &bUsageError );
                if( hOutDS != NULL )
                    GDALClose(hOutDS);
                GDALClose(hSrcDS);
            }
            GDALTranslateOptionsFree(psOptions);
        }
        CSLDestroy(papszArgv);
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    // Identical byte-to-API mapping: the whole buffer becomes the archive.
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        size, FALSE );
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // NEW ROUTE FIRST: drive the read path into IsBlockAvailable via
    // GTiffRasterBand::IReadBlock / RasterIO / GetDataCoverageStatus.
    ExerciseReadPath();

    // ANCHOR: reproduce the PoC's own path exactly (CreateCopy chain).
    ExerciseTranslatePath();

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/test.tar");
    VSIUnlink("/vsimem/out");

    return 0;
}