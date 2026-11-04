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

static void EnsureInit()
{
    static bool bInit = false;
    if( !bInit )
    {
        CPLSetConfigOption("CPL_TMPDIR", "/tmp");
        CPLSetConfigOption("GDAL_WMS_ABORT_CURL_REQUEST", "YES");
        GDALAllRegister();
        bInit = true;
    }
}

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

// ------------------------------------------------------------------
// H3 exploration: drive the opened TIFF source dataset through direct
// read / coverage-status / metadata paths that call IsBlockAvailable
// from a different public entry point than the CreateCopy coverage scan.
// This exercises GTiffOddBitsBand::IReadBlock (NBITS files) and the
// IReadBlock / GetMetadataItem routes into the same td_stripoffset /
// td_stripbytecount index that the PoC overflows via CreateCopy.
// ------------------------------------------------------------------
static void ExploreSourceDataset(GDALDatasetH hSrcDS)
{
    if( hSrcDS == NULL )
        return;

    const int nBands = GDALGetRasterCount(hSrcDS);
    GDALDataset* poDS = reinterpret_cast<GDALDataset*>(hSrcDS);
    const int nXSize = poDS->GetRasterXSize();
    const int nYSize = poDS->GetRasterYSize();

    if( nXSize <= 0 || nYSize <= 0 || nBands <= 0 )
        return;

    // Bound the work so the fuzzer stays fast; the overflow is triggered
    // by the strile array index, not by processing a large raster.
    const int nReadX = (nXSize > 256) ? 256 : nXSize;
    const int nReadY = (nYSize > 256) ? 256 : nYSize;

    for( int iBand = 1; iBand <= nBands && iBand <= 4; ++iBand )
    {
        GDALRasterBandH hBand = GDALGetRasterBand(hSrcDS, iBand);
        if( hBand == NULL )
            continue;

        GDALRasterBand* poBand = reinterpret_cast<GDALRasterBand*>(hBand);

        // Route 1: GetMetadataItem for block offset/size -> IsBlockAvailable.
        // These keys make GTiffRasterBand::GetMetadataItem call
        // IsBlockAvailable with a block id derived from the coordinates.
        poBand->GetMetadataItem("BLOCK_OFFSET_0_0", "TIFF");
        poBand->GetMetadataItem("BLOCK_SIZE_0_0", "TIFF");

        // Route 2: coverage status -> IGetDataCoverageStatus -> IsBlockAvailable
        // via a direct public call (GDALGetDataCoverageStatus), different
        // entry point than the CreateCopy whole-raster scan.
        double dfDataPct = 0.0;
        poBand->GetDataCoverageStatus(0, 0, nReadX, nReadY,
                                      GDAL_DATA_COVERAGE_STATUS_DATA,
                                      &dfDataPct);

        // Route 3: direct RasterIO read -> IReadBlock (byte / odd-bits /
        // JPEG overview band variants depending on dialect) -> IsBlockAvailable.
        const GDALDataType eDT = poBand->GetRasterDataType();
        int nDTSize = GDALGetDataTypeSizeBytes(eDT);
        if( nDTSize <= 0 )
            nDTSize = 1;

        // Clamp allocation to a sane size.
        const size_t nPixels =
            static_cast<size_t>(nReadX) * static_cast<size_t>(nReadY);
        if( nPixels == 0 || nPixels > 1000000 )
            continue;

        void* pBuf = VSIMalloc(nPixels * nDTSize);
        if( pBuf == NULL )
            continue;

        poBand->RasterIO(GF_Read, 0, 0, nReadX, nReadY,
                         pBuf, nReadX, nReadY, eDT, 0, 0,
                         NULL);

        VSIFree(pBuf);
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    // --- Keep the reference harness byte-to-API mapping EXACTLY so the
    //     recorded PoC (a FUZZER_FRIENDLY_ARCHIVE tar) remains valid ---
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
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
                // --- H3 EXPLORATION: drive the SAME parsed TIFF state
                //     through the direct read / coverage / metadata routes
                //     into IsBlockAvailable BEFORE the anchored CreateCopy
                //     path below. On the fixed build (where the CreateCopy
                //     crash is gone) this exploration still runs and lets
                //     the fuzzer vary BitsPerSample / strip tag counts to
                //     reach GTiffOddBitsBand::IReadBlock and the sibling
                //     IReadBlock callers. ---
                ExploreSourceDataset(hSrcDS);

                // --- ANCHOR: the reference harness's own call path that
                //     reproduces the recorded crash (CreateCopy coverage
                //     scan -> IGetDataCoverageStatus -> IsBlockAvailable). ---
                GDALDatasetH hOutDS = GDALTranslate(
                    "/vsimem/out.tif", hSrcDS, psOptions, NULL);
                if( hOutDS != NULL )
                    GDALClose(hOutDS);

                GDALClose(hSrcDS);
            }
            GDALTranslateOptionsFree(psOptions);
        }
        CSLDestroy(papszArgv);
    }

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/test.tar");
    VSIUnlink("/vsimem/out.tif");

    return 0;
}