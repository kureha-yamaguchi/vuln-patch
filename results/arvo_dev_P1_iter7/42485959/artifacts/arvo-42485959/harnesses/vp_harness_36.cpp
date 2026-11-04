/******************************************************************************
 * GDAL fuzz harness — sibling-bug probe (H4): GTiffJPEGOverviewBand route
 * into GTiffDataset::IsBlockAvailable.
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
        bInit = true;
        CPLSetConfigOption("CPL_TMPDIR", "/tmp");
        CPLSetConfigOption("DISABLE_OPEN_REAL_NETCDF_FILES", "YES");
        CPLSetConfigOption("GDAL_PDF_RENDERING_OPTIONS", "RASTER,VECTOR");
        CPLSetConfigOption("GDAL_WMS_ABORT_CURL_REQUEST", "YES");
        // Keep memory consumption bounded: small block cache, hard cap on
        // declared raster dimensions, so that exploring overviews / coverage
        // cannot drive a transient OOM that would mask the real defect.
        CPLSetConfigOption("GDAL_CACHEMAX", "16");
        CPLSetConfigOption("CPL_DEBUG", "OFF");
        GDALAllRegister();
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    // Mirror the reference harness's byte->API mapping EXACTLY: the entire
    // (data,size) blob is the FUZZER_FRIENDLY_ARCHIVE tar presented through
    // /vsimem, and gdal_translate drives the source "in" member.
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        static_cast<vsi_l_offset>(size), FALSE );
    if( fp != NULL )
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

    // ---------------------------------------------------------------
    // EXPLORATION (new route): before the anchored translate, open the
    // source dataset read-only and drive the OVERVIEW band read path.
    // GTiffJPEGOverviewBand::IReadBlock -> IsBlockAvailable is reachable
    // only for JPEG-compressed GTiffs with overview directories, a caller
    // of IsBlockAvailable not exercised by the coverage / createcopy path.
    // We read only ONE block of ONE overview band, with strict size caps,
    // so the probe can never grow memory unboundedly.
    // ---------------------------------------------------------------
    {
        GDALDatasetH hProbeDS =
            GDALOpen("/vsitar//vsimem/test.tar/in", GA_ReadOnly);
        if( hProbeDS != NULL )
        {
            GDALDataset* poDS = reinterpret_cast<GDALDataset*>(hProbeDS);
            const int nBands = poDS->GetRasterCount();
            if( nBands > 0 )
            {
                GDALRasterBand* poBand = poDS->GetRasterBand(1);
                if( poBand != NULL )
                {
                    const int nOvr = poBand->GetOverviewCount();
                    for( int iOvr = 0; iOvr < nOvr && iOvr < 8; ++iOvr )
                    {
                        GDALRasterBand* poOvr = poBand->GetOverview(iOvr);
                        if( poOvr == NULL )
                            continue;

                        int nBXSize = 0, nBYSize = 0;
                        poOvr->GetBlockSize(&nBXSize, &nBYSize);

                        // Reject implausibly large block geometries so the
                        // probe cannot allocate a huge scratch buffer.
                        if( nBXSize <= 0 || nBYSize <= 0 ||
                            nBXSize > 4096 || nBYSize > 4096 )
                            continue;

                        // ReadBlock drives IReadBlock (for JPEG overviews,
                        // GTiffJPEGOverviewBand::IReadBlock), which consults
                        // IsBlockAvailable with an nBlockId derived from the
                        // overview block geometry. Read just block (0,0).
                        const GDALDataType eDT = poOvr->GetRasterDataType();
                        const int nDTSize = GDALGetDataTypeSizeBytes(eDT);
                        if( nDTSize <= 0 )
                            continue;

                        const size_t nBytes =
                            static_cast<size_t>(nBXSize) *
                            static_cast<size_t>(nBYSize) *
                            static_cast<size_t>(nDTSize);
                        if( nBytes == 0 || nBytes > (16u * 1024u * 1024u) )
                            continue;

                        void* pScratch = VSIMalloc(nBytes);
                        if( pScratch == NULL )
                            continue;
                        memset(pScratch, 0, nBytes);
                        // Request a single block read; errors are swallowed
                        // by the quiet handler. The point is reaching the
                        // overview IReadBlock -> IsBlockAvailable path.
                        poOvr->ReadBlock(0, 0, pScratch);
                        VSIFree(pScratch);

                        // Also probe the coverage query on the overview band
                        // (another IsBlockAvailable caller) over a tiny
                        // window, which stays O(1) in memory.
                        double dfPct = 0.0;
                        poOvr->GetDataCoverageStatus(0, 0, 1, 1, 0, &dfPct);

                        // One overview is enough to open the route; avoid
                        // iterating many of them to keep per-input work low.
                        break;
                    }
                }
            }
            GDALClose(hProbeDS);
        }
    }

    // ---------------------------------------------------------------
    // ANCHOR: the recorded-PoC path through gdal_translate's CreateCopy
    // -> GDALDatasetCopyWholeRaster -> IGetDataCoverageStatus ->
    // IsBlockAvailable. Keep this exactly as the reference harness drives
    // it so the seed still reproduces, and so on a fixed build the whole
    // thing runs and the fuzzer can explore the overview route above.
    // ---------------------------------------------------------------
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
    CPLPopErrorHandler();

    VSIUnlink("/vsimem/out.tif");
    VSIUnlink("/vsimem/test.tar");

    return 0;
}