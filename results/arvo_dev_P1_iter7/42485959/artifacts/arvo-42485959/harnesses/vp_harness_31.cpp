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
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

static bool g_init = false;

int LLVMFuzzerInitialize(int* /*argc*/, char*** argv)
{
    const char* exe_path = (*argv)[0];
    CPLSetConfigOption("GDAL_DATA", CPLGetPath(exe_path));
    CPLSetConfigOption("CPL_TMPDIR", "/tmp");
    CPLSetConfigOption("DISABLE_OPEN_REAL_NETCDF_FILES", "YES");
    CPLSetConfigOption("GDAL_PDF_RENDERING_OPTIONS", "RASTER,VECTOR");
    CPLSetConfigOption("GDAL_WMS_ABORT_CURL_REQUEST", "YES");
    // Keep block cache tiny so no exploration path can balloon RSS.
    CPLSetConfigOption("GDAL_CACHEMAX", "16");
    GDALAllRegister();
    g_init = true;
    return 0;
}

// Cheap probe of the IsBlockAvailable region on a GTiff dataset/band without
// reading any raster data (no large allocations). We only:
//   - query per-band metadata items (GTiffRasterBand::GetMetadataItem calls
//     IsBlockAvailable for block offset/size domains), and
//   - request 1x1 data-coverage status at a few corners (which computes a
//     single nBlockId and feeds IsBlockAvailable along IGetDataCoverageStatus),
//   - repeat for overview bands (GTiffJPEGOverviewBand::IReadBlock sibling
//     geometry is exercised indirectly via overview coverage queries).
// All of these allocate O(1) memory, so they cannot OOM.
static void CheapProbe(GDALDatasetH hDS)
{
    if( hDS == nullptr )
        return;

    GDALDataset* poDS = reinterpret_cast<GDALDataset*>(hDS);
    const int nBands = poDS->GetRasterCount();
    if( nBands <= 0 )
        return;

    const int nMaxBands = (nBands > 4) ? 4 : nBands;

    for( int iBand = 1; iBand <= nMaxBands; ++iBand )
    {
        GDALRasterBand* poBand = poDS->GetRasterBand(iBand);
        if( poBand == nullptr )
            continue;

        // --- Route: GTiffRasterBand::GetMetadataItem -> IsBlockAvailable.
        // These metadata domains/keys cause the GTiff band to look up block
        // offset/size via IsBlockAvailable with a parsed nBlockId.
        static const char* const apszDomains[] = {
            "TIFF", nullptr
        };
        static const char* const apszKeys[] = {
            "BLOCK_OFFSET_0_0",
            "BLOCK_SIZE_0_0",
            "JPEGTABLES",
            "IFD_OFFSET",
            nullptr
        };
        for( int d = 0; apszDomains[d] != nullptr || d == 0; ++d )
        {
            const char* pszDomain = apszDomains[d];
            for( int k = 0; apszKeys[k] != nullptr; ++k )
            {
                // Return value is library-owned; do not free.
                (void)poBand->GetMetadataItem(apszKeys[k], pszDomain);
            }
            if( pszDomain == nullptr )
                break;
        }

        // --- Route: IGetDataCoverageStatus -> IsBlockAvailable.
        // 1x1 queries at corners only: computes a single nBlockId each,
        // allocates nothing large.
        const int nXS = poBand->GetXSize();
        const int nYS = poBand->GetYSize();
        if( nXS > 0 && nYS > 0 )
        {
            const int xs[2] = { 0, (nXS > 1 ? nXS - 1 : 0) };
            const int ys[2] = { 0, (nYS > 1 ? nYS - 1 : 0) };
            for( int xi = 0; xi < 2; ++xi )
            {
                for( int yi = 0; yi < 2; ++yi )
                {
                    double dfPct = 0.0;
                    (void)poBand->GetDataCoverageStatus(
                        xs[xi], ys[yi], 1, 1, 0, &dfPct);
                }
            }
        }

        // --- Route into overview bands (e.g. GTiffJPEGOverviewBand).
        // Exercise their IsBlockAvailable via 1x1 coverage queries only.
        const int nOvr = poBand->GetOverviewCount();
        const int nMaxOvr = (nOvr > 8) ? 8 : nOvr;
        for( int o = 0; o < nMaxOvr; ++o )
        {
            GDALRasterBand* poOvr = poBand->GetOverview(o);
            if( poOvr == nullptr )
                continue;
            const int oXS = poOvr->GetXSize();
            const int oYS = poOvr->GetYSize();
            if( oXS <= 0 || oYS <= 0 )
                continue;
            const int oxs[2] = { 0, (oXS > 1 ? oXS - 1 : 0) };
            const int oys[2] = { 0, (oYS > 1 ? oYS - 1 : 0) };
            for( int xi = 0; xi < 2; ++xi )
            {
                for( int yi = 0; yi < 2; ++yi )
                {
                    double dfPct = 0.0;
                    (void)poOvr->GetDataCoverageStatus(
                        oxs[xi], oys[yi], 1, 1, 0, &dfPct);
                }
            }
            // Overview metadata item (also touches IsBlockAvailable region).
            (void)poOvr->GetMetadataItem("BLOCK_OFFSET_0_0", "TIFF");
        }
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if( !g_init )
    {
        // Fallback init (in case Initialize was not invoked by the driver).
        CPLSetConfigOption("GDAL_CACHEMAX", "16");
        GDALAllRegister();
        g_init = true;
    }

    // ---- EXACT reference byte-to-API mapping for the PoC ----
    // Mount the whole fuzz input as the tar archive, verbatim, same as the
    // reference harness.
    VSILFILE* fp = VSIFileFromMemBuffer(
            "/vsimem/test.tar",
            reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
            size, FALSE );
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    char** papszArgv = NULL;

    // Keep the output-size guard FIRST, exactly as the reference harness.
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
                // ---- NEW ROUTE (cheap, pre-translate): drive the SAME parsed
                // source dataset through GetMetadataItem / GetDataCoverageStatus
                // on full-res and overview bands. These reach
                // GTiffRasterBand::GetMetadataItem, IGetDataCoverageStatus and
                // the JPEG-overview band coverage path -> IsBlockAvailable,
                // without any large raster-data allocation (so no OOM).
                CheapProbe(hSrcDS);

                // ---- ANCHOR: reproduce the recorded PoC path exactly:
                // GDALTranslate -> GDALCreateCopy -> GTiffDataset::CreateCopy
                // -> GDALDatasetCopyWholeRaster -> IGetDataCoverageStatus
                // -> IsBlockAvailable.
                int bUsageError = FALSE;
                GDALDatasetH hOutDS = GDALTranslate(
                    "/vsimem/out.tif", hSrcDS, psOptions, &bUsageError );
                if( hOutDS != NULL )
                {
                    GDALClose(hOutDS);
                }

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