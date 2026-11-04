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
    // Keep internal block cache small to avoid harness-induced OOM.
    CPLSetConfigOption("GDAL_CACHEMAX", "16");
    GDALAllRegister();
    return 0;
}

static void EnsureInit()
{
    static bool bInit = false;
    if( !bInit )
    {
        bInit = true;
        CPLSetConfigOption("GDAL_CACHEMAX", "16");
        GDALAllRegister();
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    // --- Keep the reference harness byte-to-API mapping EXACTLY. ---
    // The whole (data,size) buffer is the FUZZER_FRIENDLY_ARCHIVE tar; the
    // source raster lives at /vsitar//vsimem/test.tar/in and options at cmd.txt.
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)), size, FALSE );
    if( fp != nullptr )
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // ----------------------------------------------------------------
    // NEW ROUTE (H4-flavoured): before the anchored GDALTranslate, open the
    // source dataset directly and drive IsBlockAvailable through a DIFFERENT
    // caller chain than the PoC's CreateCopy path:
    //   GetDataCoverageStatus -> IGetDataCoverageStatus -> IsBlockAvailable
    // run on OVERVIEW bands (the JPEG-overview / reduced-resolution band path).
    // We keep each query to a single block (1x1 window clamped to block size)
    // so no large buffer is ever allocated -> no harness-induced OOM.
    // ----------------------------------------------------------------
    {
        GDALDatasetH hProbeDS =
            GDALOpen( "/vsitar//vsimem/test.tar/in", GA_ReadOnly );
        if( hProbeDS != nullptr )
        {
            GDALDataset* poDS = reinterpret_cast<GDALDataset*>(hProbeDS);
            const int nBands = poDS->GetRasterCount();
            const int nBandsToProbe = (nBands < 4) ? nBands : 4;

            for( int iBand = 1; iBand <= nBandsToProbe; ++iBand )
            {
                GDALRasterBand* poBand = poDS->GetRasterBand(iBand);
                if( poBand == nullptr )
                    continue;

                // Probe the full-resolution band's coverage status for the
                // first block only. nBlockId is derived from block geometry,
                // which is exactly the value the IsBlockAvailable bug trusts
                // against td_stripoffset_entry.tdir_count.
                {
                    int nBX = 0, nBY = 0;
                    poBand->GetBlockSize(&nBX, &nBY);
                    // Cap the query window so the coverage scan touches at most
                    // one block and allocates nothing large.
                    if( nBX > 0 && nBY > 0 )
                    {
                        int nQX = (nBX < 16) ? nBX : 16;
                        int nQY = (nBY < 16) ? nBY : 16;
                        int nRX = poBand->GetXSize();
                        int nRY = poBand->GetYSize();
                        if( nQX > nRX ) nQX = nRX;
                        if( nQY > nRY ) nQY = nRY;
                        if( nQX > 0 && nQY > 0 )
                        {
                            double dfPct = 0.0;
                            poBand->GetDataCoverageStatus(
                                0, 0, nQX, nQY,
                                GDAL_DATA_COVERAGE_STATUS_DATA, &dfPct);
                        }
                    }
                }

                // Now drive the OVERVIEW band path (H4 route-in:
                // GTiffJPEGOverviewBand / reduced-resolution IReadBlock and
                // IGetDataCoverageStatus both reach IsBlockAvailable). Query
                // coverage on each overview's first block only.
                int nOvr = poBand->GetOverviewCount();
                if( nOvr > 8 ) nOvr = 8; // bound iterations
                for( int iOvr = 0; iOvr < nOvr; ++iOvr )
                {
                    GDALRasterBand* poOvr = poBand->GetOverview(iOvr);
                    if( poOvr == nullptr )
                        continue;

                    int nOX = 0, nOY = 0;
                    poOvr->GetBlockSize(&nOX, &nOY);
                    if( nOX <= 0 || nOY <= 0 )
                        continue;

                    int nQX = (nOX < 16) ? nOX : 16;
                    int nQY = (nOY < 16) ? nOY : 16;
                    int nRX = poOvr->GetXSize();
                    int nRY = poOvr->GetYSize();
                    if( nQX > nRX ) nQX = nRX;
                    if( nQY > nRY ) nQY = nRY;
                    if( nQX <= 0 || nQY <= 0 )
                        continue;

                    // Coverage query -> IGetDataCoverageStatus ->
                    // IsBlockAvailable on the overview band, computing
                    // nBlockId from overview block geometry.
                    double dfPct = 0.0;
                    poOvr->GetDataCoverageStatus(
                        0, 0, nQX, nQY,
                        GDAL_DATA_COVERAGE_STATUS_DATA, &dfPct);
                }
            }

            GDALClose(hProbeDS);
        }
    }

    // ----------------------------------------------------------------
    // ANCHOR: the reference harness's GDALTranslate path, byte-identical
    // in how it consumes the input. This is what makes the recorded PoC a
    // valid seed; on the vulnerable build it reproduces via CreateCopy ->
    // GDALDatasetCopyWholeRaster -> IGetDataCoverageStatus -> IsBlockAvailable.
    // ----------------------------------------------------------------
    char** papszArgv = nullptr;
    papszArgv = CSLAddString(papszArgv, "-limit_outsize");
    papszArgv = CSLAddString(papszArgv, "1000000");

    VSILFILE* fpCmd = VSIFOpenL("/vsitar//vsimem/test.tar/cmd.txt", "rb");
    if( fpCmd != nullptr )
    {
        const char* pszLine = nullptr;
        while( (pszLine = CPLReadLineL(fpCmd)) != nullptr )
        {
            if( !EQUAL(pszLine, "-limit_outsize") )
                papszArgv = CSLAddString(papszArgv, pszLine);
        }
        VSIFCloseL(fpCmd);
    }

    if( papszArgv != nullptr )
    {
        GDALTranslateOptions* psOptions =
            GDALTranslateOptionsNew(papszArgv, nullptr);
        if( psOptions != nullptr )
        {
            GDALDatasetH hSrcDS =
                GDALOpen( "/vsitar//vsimem/test.tar/in", GA_ReadOnly );
            if( hSrcDS != nullptr )
            {
                int bUsageError = FALSE;
                GDALDatasetH hOutDS = GDALTranslate(
                    "/vsimem/out", hSrcDS, psOptions, &bUsageError );
                if( hOutDS != nullptr )
                    GDALClose(hOutDS);
                GDALClose(hSrcDS);
            }
            GDALTranslateOptionsFree(psOptions);
        }
        CSLDestroy(papszArgv);
    }

    VSIUnlink("/vsimem/out");
    VSIUnlink("/vsimem/test.tar");

    CPLPopErrorHandler();
    return 0;
}