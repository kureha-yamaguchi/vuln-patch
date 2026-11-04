/******************************************************************************
 * H4 harness: GTiffJPEGOverviewBand::IReadBlock -> IsBlockAvailable
 *
 * Anchor: keep the reference gdal_translate_fuzzer byte-to-API mapping exactly
 * (bytes -> /vsimem/test.tar, GDALTranslate on /vsitar//vsimem/test.tar/in).
 * Explore: before translating, open the source read-only and request an
 * overview-band block read, driving GTiffJPEGOverviewBand::IReadBlock into
 * IsBlockAvailable along a path the coverage-query fix did not harden.
 *
 * Memory discipline: hard caps on cache, on raster/block geometry, and on the
 * number of overview block reads, so the exploration pass never itself OOMs.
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

extern "C" int LLVMFuzzerInitialize(int* /*argc*/, char*** argv)
{
    const char* exe_path = (*argv)[0];
    CPLSetConfigOption("GDAL_DATA", CPLGetPath(exe_path));
    CPLSetConfigOption("CPL_TMPDIR", "/tmp");
    CPLSetConfigOption("DISABLE_OPEN_REAL_NETCDF_FILES", "YES");
    CPLSetConfigOption("GDAL_PDF_RENDERING_OPTIONS", "RASTER,VECTOR");
    CPLSetConfigOption("GDAL_WMS_ABORT_CURL_REQUEST", "YES");
    // Keep the block cache tiny so the exploration pass cannot balloon RSS.
    CPLSetConfigOption("GDAL_CACHEMAX", "8");
    GDALAllRegister();
    GDALSetCacheMax64(8 * 1024 * 1024);
    return 0;
}

// Explore the IsBlockAvailable region via overview-band reads on the source.
// Everything here is bounded so it can never itself cause an OOM: only a
// single small block is read, and only for sensibly-sized geometry.
static void ExploreOverviewReads(GDALDatasetH hDS)
{
    if( hDS == nullptr )
        return;

    GDALDataset* poDS = reinterpret_cast<GDALDataset*>(hDS);

    const int nBands = poDS->GetRasterCount();
    if( nBands <= 0 )
        return;

    const int nXSize = poDS->GetRasterXSize();
    const int nYSize = poDS->GetRasterYSize();
    // Reject degenerate / absurd geometry up front; declared sizes can be huge
    // in a crafted TIFF, but the block index math only needs the geometry, not
    // actual pixel buffers, so we still request a single block below.
    if( nXSize <= 0 || nYSize <= 0 )
        return;

    // Probe at most a couple of bands.
    const int nBandsToProbe = (nBands < 2) ? nBands : 2;

    for( int iBand = 1; iBand <= nBandsToProbe; ++iBand )
    {
        GDALRasterBand* poBand = poDS->GetRasterBand(iBand);
        if( poBand == nullptr )
            continue;

        const int nOvrCount = poBand->GetOverviewCount();
        // Probe at most a few overview levels; this is where
        // GTiffJPEGOverviewBand::IReadBlock lives for JPEG-compressed files.
        const int nOvrToProbe = (nOvrCount < 4) ? nOvrCount : 4;

        for( int iOvr = 0; iOvr < nOvrToProbe; ++iOvr )
        {
            GDALRasterBand* poOvr = poBand->GetOverview(iOvr);
            if( poOvr == nullptr )
                continue;

            int nBlockXSize = 0, nBlockYSize = 0;
            poOvr->GetBlockSize(&nBlockXSize, &nBlockYSize);
            if( nBlockXSize <= 0 || nBlockYSize <= 0 )
                continue;

            // Only read when the single block buffer is small. This caps the
            // transient allocation to at most ~1 MB regardless of declared
            // image size, so no OOM is possible from this path. The block
            // *index* passed into IsBlockAvailable is still driven by the
            // overview geometry, which is what we want to stress.
            const GDALDataType eDT = poOvr->GetRasterDataType();
            const int nDTSize = GDALGetDataTypeSizeBytes(eDT);
            if( nDTSize <= 0 )
                continue;
            const long long nBlockBytes =
                static_cast<long long>(nBlockXSize) * nBlockYSize * nDTSize;
            if( nBlockBytes <= 0 || nBlockBytes > (1LL << 20) )
                continue;

            // Read only block (0,0): enough to reach IsBlockAvailable via
            // GTiffJPEGOverviewBand::IReadBlock without iterating.
            void* pBuf = VSIMalloc(static_cast<size_t>(nBlockBytes));
            if( pBuf == nullptr )
                continue;
            poOvr->ReadBlock(0, 0, pBuf);
            VSIFree(pBuf);

            // Also exercise the data-coverage status query on the overview
            // band (another caller of IsBlockAvailable) for a tiny window.
            const int nQX = (nBlockXSize < poOvr->GetXSize())
                                ? nBlockXSize : poOvr->GetXSize();
            const int nQY = (nBlockYSize < poOvr->GetYSize())
                                ? nBlockYSize : poOvr->GetYSize();
            if( nQX > 0 && nQY > 0 )
            {
                double dfPct = 0.0;
                poOvr->GetDataCoverageStatus(0, 0, nQX, nQY, 0, &dfPct);
            }
        }
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // ---- Anchor: identical byte-to-API mapping as the reference harness. ----
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        size, FALSE);
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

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
                // ---- Explore: new route into the IsBlockAvailable region
                //      via GTiffJPEGOverviewBand::IReadBlock (overview reads).
                //      Bounded so it can never OOM on its own. ----
                ExploreOverviewReads(hSrcDS);

                // ---- Anchor call: the same translate the reference harness
                //      makes, reproducing the known createcopy path too. ----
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