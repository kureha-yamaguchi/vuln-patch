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

// One-time library initialisation.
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
    // Keep the block cache tiny so the harness itself never exhausts RAM.
    CPLSetConfigOption("GDAL_CACHEMAX", "8");
    GDALAllRegister();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    // --- Anchor: reproduce the reference harness's byte-to-API mapping. ---
    // The PoC is a FUZZER_FRIENDLY_ARCHIVE "tar" whose member "in" is the
    // crafted TIFF.  We feed (data, size) verbatim into /vsimem/test.tar the
    // same way the reference harness does, so the recorded PoC remains a valid
    // seed that triggers the crash through GDALTranslate -> CreateCopy ->
    // GDALDatasetCopyWholeRaster -> IGetDataCoverageStatus -> IsBlockAvailable.
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)), size, FALSE );
    if( fp != NULL )
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    char** papszArgv = NULL;
    // Prevent generating too big output raster (set first, as in reference).
    papszArgv = CSLAddString(papszArgv, "-limit_outsize");
    papszArgv = CSLAddString(papszArgv, "1000000");

    // Read optional command file exactly like the reference harness.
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

    // --- Explore: open the source and drive the JPEG-overview read path. ---
    // This is the NEW ROUTE (H4): before running GDALTranslate we open the
    // source dataset directly and, if it exposes overviews, request an
    // overview band read.  For a JPEG-compressed GTiff with internal overview
    // directories this drives GTiffJPEGOverviewBand::IReadBlock, which is a
    // distinct caller of IsBlockAvailable from the coverage-query path.
    GDALDatasetH hSrcProbe =
        GDALOpen( "/vsitar//vsimem/test.tar/in", GA_ReadOnly );
    if( hSrcProbe != NULL )
    {
        int nBands = GDALGetRasterCount(hSrcProbe);
        // Keep the probe cheap and bounded so the harness never OOMs: look at
        // the first band only, and read a single overview block of modest
        // declared size.  IReadBlock reads exactly one block (GetBlockSize),
        // and we refuse absurd block geometries.
        if( nBands >= 1 )
        {
            GDALRasterBandH hBand = GDALGetRasterBand(hSrcProbe, 1);
            if( hBand != NULL )
            {
                int nOvr = GDALGetOverviewCount(hBand);
                // Probe the first overview only.
                if( nOvr > 0 )
                {
                    GDALRasterBandH hOvr = GDALGetOverview(hBand, 0);
                    if( hOvr != NULL )
                    {
                        int nBX = 0, nBY = 0;
                        GDALGetBlockSize(hOvr, &nBX, &nBY);
                        // Guard against pathological block sizes to keep the
                        // harness allocation small (this is the root-cause
                        // relevant call, not a bulk read).
                        if( nBX > 0 && nBY > 0 &&
                            nBX <= 8192 && nBY <= 8192 )
                        {
                            int nDTSize = GDALGetDataTypeSizeBytes(
                                GDALGetRasterDataType(hOvr));
                            if( nDTSize <= 0 )
                                nDTSize = 1;
                            size_t nBufSize =
                                static_cast<size_t>(nBX) *
                                static_cast<size_t>(nBY) *
                                static_cast<size_t>(nDTSize);
                            if( nBufSize > 0 && nBufSize <= (16u * 1024u * 1024u) )
                            {
                                void* pBuf = VSIMalloc(nBufSize);
                                if( pBuf != NULL )
                                {
                                    // Single overview block read -> the H4
                                    // route into IsBlockAvailable. nBlockId is
                                    // derived from block geometry inside the
                                    // library; a crafted strip-count mismatch
                                    // lets a valid index run past the strile
                                    // array.
                                    GDALReadBlock(hOvr, 0, 0, pBuf);
                                    VSIFree(pBuf);
                                }
                            }
                        }
                    }
                }
            }
        }
        GDALClose(hSrcProbe);
    }

    // --- Anchor call: run the translate pipeline (CreateCopy path). ---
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
                    "/vsimem/out.tif", hSrcDS, psOptions, NULL );
                if( hOutDS != NULL )
                    GDALClose(hOutDS);
                GDALClose(hSrcDS);
            }
            GDALTranslateOptionsFree(psOptions);
        }
    }

    CSLDestroy(papszArgv);
    CPLPopErrorHandler();

    VSIUnlink("/vsimem/out.tif");
    VSIUnlink("/vsimem/test.tar");

    return 0;
}