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

// One-time library init (mirrors the reference harness's LLVMFuzzerInitialize).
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
    // Keep the block cache tiny so neither the JPEG-overview read path nor the
    // translate path accumulates allocations and trips a libFuzzer OOM that is
    // our own fault rather than the library's.
    CPLSetConfigOption("GDAL_CACHEMAX", "16");
    GDALAllRegister();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    // --- Keep the reference harness's byte-to-API mapping EXACTLY. ---
    // The recorded PoC is a FUZZER_FRIENDLY_ARCHIVE containing "in" (the TIFF)
    // and optionally "cmd.txt". We feed (data,size) to the same /vsimem tar
    // and drive GDALTranslate the same way the reference harness does. This is
    // the anchor that reproduces the known IGetDataCoverageStatus ->
    // IsBlockAvailable overflow.
    VSILFILE* fp = VSIFileFromMemBuffer( "/vsimem/test.tar",
            reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)), size, FALSE );
    if( fp )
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

    // --- EXPLORATION (H4): drive the JPEG-overview band read path. ---
    // Before the anchored GDALTranslate, open the source directly and, if it
    // exposes overviews (the GTiffJPEGOverviewBand case is reached by reading
    // an overview band of a JPEG-compressed GTiff with internal overviews),
    // issue a SINGLE bounded block read against an overview band. This routes
    // the same crafted strile-count/td_nstrips mismatch through
    // GTiffJPEGOverviewBand::IReadBlock -> GTiffDataset::IsBlockAvailable,
    // a caller the coverage-query path never exercises.
    //
    // Everything here is strictly size-capped so we never allocate large
    // buffers (which previously caused harness-induced OOM): we read at most
    // one block, and only if its declared block geometry is small.
    {
        GDALDatasetH hSrcDS = GDALOpen( "/vsitar//vsimem/test.tar/in", GA_ReadOnly );
        if( hSrcDS != NULL )
        {
            int nBands = GDALGetRasterCount(hSrcDS);
            if( nBands > 0 )
            {
                GDALRasterBandH hBand = GDALGetRasterBand(hSrcDS, 1);
                if( hBand != NULL )
                {
                    int nOvrCount = GDALGetOverviewCount(hBand);
                    // Walk overview bands; for each, do a single bounded block
                    // read to reach GTiffJPEGOverviewBand::IReadBlock.
                    for( int iOvr = 0; iOvr < nOvrCount && iOvr < 8; ++iOvr )
                    {
                        GDALRasterBandH hOvr = GDALGetOverview(hBand, iOvr);
                        if( hOvr == NULL )
                            continue;

                        int nBXSize = 0, nBYSize = 0;
                        GDALGetBlockSize(hOvr, &nBXSize, &nBYSize);

                        // Guard against huge declared block geometry so our
                        // own read buffer stays tiny. The crash we target is
                        // a heap over-READ inside IsBlockAvailable keyed on
                        // nBlockId vs td_stripoffset array allocation, not on
                        // block byte size, so a small block is sufficient.
                        if( nBXSize <= 0 || nBYSize <= 0 ||
                            nBXSize > 1024 || nBYSize > 1024 )
                            continue;

                        GDALDataType eDT = GDALGetRasterDataType(hOvr);
                        int nDTSize = GDALGetDataTypeSizeBytes(eDT);
                        if( nDTSize <= 0 || nDTSize > 16 )
                            continue;

                        size_t nBufBytes =
                            static_cast<size_t>(nBXSize) *
                            static_cast<size_t>(nBYSize) *
                            static_cast<size_t>(nDTSize);
                        if( nBufBytes == 0 || nBufBytes > (1u << 22) )
                            continue;

                        void* pBuf = VSIMalloc(nBufBytes);
                        if( pBuf == NULL )
                            continue;

                        // Read a single block (block 0,0): this is the
                        // GTiffJPEGOverviewBand::IReadBlock -> IsBlockAvailable
                        // route into the region.
                        GDALReadBlock(hOvr, 0, 0, pBuf);

                        VSIFree(pBuf);
                        // Only one overview read per input to keep execution
                        // fast and memory flat.
                        break;
                    }
                }
            }
            GDALClose(hSrcDS);
        }
    }

    // --- ANCHOR: the reference-harness translate path (reproduces the PoC). ---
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
                    "/vsimem/out", hSrcDS, psOptions, NULL );
                if( hOutDS != NULL )
                    GDALClose(hOutDS);
                GDALClose(hSrcDS);
            }
            GDALTranslateOptionsFree(psOptions);
        }
    }

    CSLDestroy(papszArgv);
    CPLPopErrorHandler();

    VSIUnlink("/vsimem/out");
    VSIUnlink("/vsimem/test.tar");

    return 0;
}