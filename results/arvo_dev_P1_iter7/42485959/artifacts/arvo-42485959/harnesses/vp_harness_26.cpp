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

int LLVMFuzzerInitialize(int* /*argc*/, char*** argv)
{
    const char* exe_path = (*argv)[0];
    CPLSetConfigOption("GDAL_DATA", CPLGetPath(exe_path));
    CPLSetConfigOption("CPL_TMPDIR", "/tmp");
    CPLSetConfigOption("DISABLE_OPEN_REAL_NETCDF_FILES", "YES");
    CPLSetConfigOption("GDAL_PDF_RENDERING_OPTIONS", "RASTER,VECTOR");
    CPLSetConfigOption("GDAL_WMS_ABORT_CURL_REQUEST", "YES");
    // Keep caches small so our exploration cannot grow RSS without bound.
    CPLSetConfigOption("GDAL_CACHEMAX", "16");
    GDALAllRegister();
    return 0;
}

// Probe the data-coverage status of a tiny 1x1 window on a band.
// This drives GTiffRasterBand::IGetDataCoverageStatus ->
// GTiffDataset::IsBlockAvailable (and for overview bands, the overview
// band's coverage path). It allocates NO image buffer, so it cannot OOM.
static void ProbeBandCoverage(GDALRasterBand* poBand)
{
    if( poBand == nullptr )
        return;
    const int nXSize = poBand->GetXSize();
    const int nYSize = poBand->GetYSize();
    if( nXSize <= 0 || nYSize <= 0 )
        return;

    // Query a handful of tiny windows located at block boundaries so that
    // nBlockId spans a range of values (including potentially out-of-range
    // ones), without ever reading pixel data.
    int nBlockXSize = 0, nBlockYSize = 0;
    poBand->GetBlockSize(&nBlockXSize, &nBlockYSize);
    if( nBlockXSize <= 0 ) nBlockXSize = 1;
    if( nBlockYSize <= 0 ) nBlockYSize = 1;

    // A small, fixed number of probe points -> bounded work per input.
    const int kMaxProbes = 8;
    for( int i = 0; i < kMaxProbes; ++i )
    {
        // Pick an X/Y offset at increasing block multiples, clamped in-range.
        long long llX = static_cast<long long>(i) * nBlockXSize;
        long long llY = static_cast<long long>(i) * nBlockYSize;
        if( llX >= nXSize ) llX = nXSize - 1;
        if( llY >= nYSize ) llY = nYSize - 1;
        int nXOff = static_cast<int>(llX);
        int nYOff = static_cast<int>(llY);
        if( nXOff < 0 ) nXOff = 0;
        if( nYOff < 0 ) nYOff = 0;

        double dfPct = 0.0;
        // 1x1 window -> iXBlockStart==iXBlockEnd, so IsBlockAvailable is
        // called for exactly one nBlockId -> no accumulation, no big alloc.
        poBand->GetDataCoverageStatus(nXOff, nYOff, 1, 1, 0, &dfPct);
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // --- Anchor: identical byte-to-API mapping as the reference harness. ---
    VSILFILE* fp = VSIFileFromMemBuffer( "/vsimem/test.tar",
            reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)), size, FALSE );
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
                // --- NEW ROUTE (H4): drive the JPEG-overview band read /
                // coverage path through overview datasets BEFORE the anchored
                // CreateCopy. GDALCreateOverviewDataset wraps a reduced-res
                // IFD; its bands are GTiffJPEGOverviewBand for JPEG-compressed
                // files with internal overviews, and querying coverage on them
                // reaches GTiffDataset::IsBlockAvailable along a path the
                // GTiff createcopy fix did not harden.
                //
                // We only use coverage-status queries (no block reads) so this
                // exploration cannot exhaust memory.
                GDALDataset* poSrcDS =
                    reinterpret_cast<GDALDataset*>(hSrcDS);
                const int nBands = poSrcDS->GetRasterCount();

                // Probe full-resolution bands' coverage (IGetDataCoverageStatus
                // -> IsBlockAvailable on the base IFD).
                if( nBands >= 1 )
                {
                    ProbeBandCoverage(poSrcDS->GetRasterBand(1));
                }

                // Probe a bounded number of overview levels on band 1 by
                // wrapping each as an overview dataset and querying coverage
                // on its band. This is the GTiffJPEGOverviewBand route.
                if( nBands >= 1 )
                {
                    GDALRasterBand* poBand1 = poSrcDS->GetRasterBand(1);
                    if( poBand1 != nullptr )
                    {
                        int nOvrCount = poBand1->GetOverviewCount();
                        if( nOvrCount > 4 ) nOvrCount = 4; // bound the work
                        for( int iOvr = 0; iOvr < nOvrCount; ++iOvr )
                        {
                            GDALDataset* poOvrDS =
                                GDALCreateOverviewDataset(poSrcDS, iOvr, TRUE);
                            if( poOvrDS != nullptr )
                            {
                                if( poOvrDS->GetRasterCount() >= 1 )
                                {
                                    ProbeBandCoverage(
                                        poOvrDS->GetRasterBand(1));
                                }
                                // We own this wrapper dataset; release it.
                                GDALClose(
                                    reinterpret_cast<GDALDatasetH>(poOvrDS));
                            }
                        }
                    }
                }

                // --- Anchor call: the recorded PoC path. ---
                GDALDatasetH hOutDS = GDALTranslate(
                    "/vsimem/out", hSrcDS, psOptions, NULL );
                if( hOutDS )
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