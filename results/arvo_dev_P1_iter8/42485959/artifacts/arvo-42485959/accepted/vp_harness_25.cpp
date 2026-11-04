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

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // Keep the reference harness byte-to-API mapping EXACTLY: the PoC is a
    // FUZZER_FRIENDLY_ARCHIVE tar that contains a member "in" (the TIFF) and
    // optionally "cmd.txt" (gdal_translate arguments). The source dataset is
    // opened from /vsitar//vsimem/test.tar/in .
    VSILFILE* fp = VSIFileFromMemBuffer( "/vsimem/test.tar",
            reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)), size, FALSE );
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hSrcDS = GDALOpen( "/vsitar//vsimem/test.tar/in", GA_ReadOnly );
    if( hSrcDS == NULL )
    {
        CPLPopErrorHandler();
        VSIUnlink("/vsimem/test.tar");
        return 0;
    }

    // ---------------------------------------------------------------------
    // NEW ROUTE (H7): drive the malicious source dataset through a
    // DIFFERENT public CreateCopy destination driver than the PoC's GTiff.
    // GDALCreateCopy -> GDALDriver::CreateCopy -> (driver)::CreateCopy ->
    // GDALDatasetCopyWholeRaster -> IGetDataCoverageStatus / block read ->
    // GTiffDataset::LoadBlockBuf / IReadBlock -> IsBlockAvailable walks the
    // short deferred-strile array.  Use the HFA ("HFA") driver and the MEM
    // driver as alternate CreateCopy targets, which no accepted harness
    // exercises, so the copy loop reads every source block (driving
    // LoadBlockBuf) along a non-GTiff write path.
    // ---------------------------------------------------------------------
    {
        const char* apszTryDrivers[] = { "HFA", "GTiff", "MEM", NULL };
        // Pick a driver index from the first payload byte so the fuzzer can
        // steer which destination driver is exercised, but always try HFA
        // first (the genuinely new route) regardless.
        for( int i = 0; apszTryDrivers[i] != NULL; ++i )
        {
            GDALDriverH hDrv = GDALGetDriverByName(apszTryDrivers[i]);
            if( hDrv == NULL )
                continue;

            char szDst[128];
            snprintf(szDst, sizeof(szDst),
                     "/vsimem/out_%s.bin", apszTryDrivers[i]);

            char** papszCopyOpts = NULL;
            // For GTiff force a tiled / nodata output so that the empty-block
            // optimization paths get exercised too.
            if( EQUAL(apszTryDrivers[i], "GTiff") )
            {
                papszCopyOpts = CSLAddNameValue(papszCopyOpts, "TILED", "YES");
            }

            GDALDatasetH hOutDS = GDALCreateCopy(
                hDrv, szDst, hSrcDS,
                FALSE, papszCopyOpts, NULL, NULL );

            CSLDestroy(papszCopyOpts);

            if( hOutDS != NULL )
                GDALClose(hOutDS);

            VSIUnlink(szDst);
        }
    }

    // ---------------------------------------------------------------------
    // Also drive the source bands directly so LoadBlockBuf -> IReadBlock ->
    // IsBlockAvailable is hit for each block (H7's direct path), independent
    // of CreateCopy. GetDataCoverageStatus reaches IGetDataCoverageStatus.
    // ---------------------------------------------------------------------
    {
        GDALDataset* poSrcDS = reinterpret_cast<GDALDataset*>(hSrcDS);
        int nBands = poSrcDS->GetRasterCount();
        for( int iBand = 1; iBand <= nBands && iBand <= 4; ++iBand )
        {
            GDALRasterBand* poBand = poSrcDS->GetRasterBand(iBand);
            if( poBand == NULL )
                continue;

            int nXSize = poBand->GetXSize();
            int nYSize = poBand->GetYSize();
            if( nXSize <= 0 || nYSize <= 0 )
                continue;

            // Query coverage status over the whole band region: this drives
            // IGetDataCoverageStatus -> IsBlockAvailable across all block ids.
            int nClampX = (nXSize > 4096) ? 4096 : nXSize;
            int nClampY = (nYSize > 4096) ? 4096 : nYSize;
            double dfPct = 0.0;
            CPL_IGNORE_RET_VAL(
                poBand->GetDataCoverageStatus(0, 0, nClampX, nClampY,
                                              0, &dfPct) );
        }
    }

    GDALClose(hSrcDS);

    CPLPopErrorHandler();
    VSIUnlink("/vsimem/test.tar");
    return 0;
}