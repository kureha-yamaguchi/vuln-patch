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
    CPLSetConfigOption("GDAL_WMS_ABORT_CURL_REQUEST", "YES");
    // Keep memory bounded.
    CPLSetConfigOption("GDAL_CACHEMAX", "16");
    GDALAllRegister();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    // Reproduce the reference harness's byte-to-API mapping EXACTLY:
    // the whole (data,size) buffer is a FUZZER_FRIENDLY_ARCHIVE "tar" that
    // contains an "in" member (the TIFF) and optionally a "cmd.txt".
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        static_cast<vsi_l_offset>(size), FALSE );
    if( fp != nullptr )
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // -----------------------------------------------------------------
    // ROUTE IN (H4): open the source GTiff read-only and, BEFORE running
    // the anchored GDALTranslate/CreateCopy copy pipeline, drive the JPEG
    // overview band read path:
    //   GDALOpen -> GetOverview -> IReadBlock -> GTiffJPEGOverviewBand::
    //   IReadBlock -> IsBlockAvailable.
    // This exercises a caller of IsBlockAvailable (the overview/read path)
    // that the coverage-status/copy path does not, giving a distinct route
    // into the vulnerable region. We keep the work tiny (a single block of
    // a single overview of a single band) so we never OOM: no bulk reads,
    // no full-raster walks.
    // -----------------------------------------------------------------
    GDALDatasetH hSrcProbe =
        GDALOpen("/vsitar//vsimem/test.tar/in", GA_ReadOnly);
    if( hSrcProbe != nullptr )
    {
        GDALDataset* poSrc = reinterpret_cast<GDALDataset*>(hSrcProbe);
        const int nBands = poSrc->GetRasterCount();
        if( nBands >= 1 )
        {
            GDALRasterBand* poBand = poSrc->GetRasterBand(1);
            if( poBand != nullptr )
            {
                const int nOvr = poBand->GetOverviewCount();
                if( nOvr > 0 )
                {
                    GDALRasterBand* poOvr = poBand->GetOverview(0);
                    if( poOvr != nullptr )
                    {
                        int nBXSize = 0;
                        int nBYSize = 0;
                        poOvr->GetBlockSize(&nBXSize, &nBYSize);
                        if( nBXSize > 0 && nBYSize > 0 )
                        {
                            // Read exactly one block (0,0) via the public
                            // block API -> GTiffJPEGOverviewBand::IReadBlock
                            // -> IsBlockAvailable. GetLockedBlockRef owns the
                            // block; we DropLock and never free it ourselves.
                            GDALRasterBlock* poBlock =
                                poOvr->GetLockedBlockRef(0, 0, TRUE);
                            if( poBlock != nullptr )
                                poBlock->DropLock();
                        }
                    }
                }
            }
        }
        GDALClose(hSrcProbe);
    }

    // -----------------------------------------------------------------
    // ANCHOR: run the recorded-PoC path through GDALTranslate exactly as
    // the reference harness does, so the seed still reaches the known
    // CreateCopy -> GDALDatasetCopyWholeRaster -> IGetDataCoverageStatus
    // -> IsBlockAvailable site. Same arg construction, same outsize limit,
    // same cmd.txt handling.
    // -----------------------------------------------------------------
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
        if( psOptions != nullptr )
        {
            GDALDatasetH hSrcDS =
                GDALOpen("/vsitar//vsimem/test.tar/in", GA_ReadOnly);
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

    VSIUnlink("/vsimem/out.tif");
    VSIUnlink("/vsimem/test.tar");

    CPLPopErrorHandler();
    return 0;
}