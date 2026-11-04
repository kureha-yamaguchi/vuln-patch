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
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *buf, size_t len);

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

static int32_t ReadI32LE(const uint8_t* p)
{
    uint32_t v = static_cast<uint32_t>(p[0]) |
                 (static_cast<uint32_t>(p[1]) << 8) |
                 (static_cast<uint32_t>(p[2]) << 16) |
                 (static_cast<uint32_t>(p[3]) << 24);
    int32_t r;
    memcpy(&r, &v, sizeof(r));
    return r;
}

// Query BLOCK_OFFSET / BLOCK_SIZE pseudo metadata in TIFF domain:
// GTiffRasterBand::GetMetadataItem -> GTiffDataset::IsBlockAvailable
static void QueryBlock(GDALRasterBandH hBand, int x, int y)
{
    char szName[64];
    snprintf(szName, sizeof(szName), "BLOCK_OFFSET_%d_%d", x, y);
    const char* pszVal = GDALGetMetadataItem(hBand, szName, "TIFF");
    (void)pszVal;
    snprintf(szName, sizeof(szName), "BLOCK_SIZE_%d_%d", x, y);
    pszVal = GDALGetMetadataItem(hBand, szName, "TIFF");
    (void)pszVal;
}

static void ProbeBand(GDALRasterBandH hBand, int nExtraX, int nExtraY)
{
    if( hBand == NULL )
        return;
    int nBlockX = 0, nBlockY = 0;
    GDALGetBlockSize(hBand, &nBlockX, &nBlockY);
    const int nXSize = GDALGetRasterBandXSize(hBand);
    const int nYSize = GDALGetRasterBandYSize(hBand);
    int nBlocksX = 1, nBlocksY = 1;
    if( nBlockX > 0 )
        nBlocksX = static_cast<int>((static_cast<GIntBig>(nXSize) + nBlockX - 1) / nBlockX);
    if( nBlockY > 0 )
        nBlocksY = static_cast<int>((static_cast<GIntBig>(nYSize) + nBlockY - 1) / nBlockY);

    // Walk the in-range blocks (bounded), forward then the far end, so that
    // both "first allocation" and "realloc growth" branches get exercised.
    int nCount = 0;
    for( int y = 0; y < nBlocksY && nCount < 48; ++y )
    {
        for( int x = 0; x < nBlocksX && nCount < 48; ++x, ++nCount )
            QueryBlock(hBand, x, y);
    }
    if( nBlocksX > 0 && nBlocksY > 0 )
    {
        QueryBlock(hBand, nBlocksX - 1, nBlocksY - 1);
        QueryBlock(hBand, 0, nBlocksY - 1);
        QueryBlock(hBand, nBlocksX - 1, 0);
    }
    // Fuzzer-owned coordinates, full range (no clamping).
    QueryBlock(hBand, nExtraX, nExtraY);
    QueryBlock(hBand, nExtraY, nExtraX);
}

static void ProbeDataset(GDALDatasetH hDS, int nExtraX, int nExtraY)
{
    if( hDS == NULL )
        return;
    int nBands = GDALGetRasterCount(hDS);
    if( nBands > 4 )
        nBands = 4;
    for( int i = 1; i <= nBands; ++i )
    {
        GDALRasterBandH hBand = GDALGetRasterBand(hDS, i);
        ProbeBand(hBand, nExtraX, nExtraY);
        if( hBand == NULL )
            continue;
        // Internal overviews are GTiffRasterBand on other directories.
        int nOvr = GDALGetOverviewCount(hBand);
        if( nOvr > 3 )
            nOvr = 3;
        for( int j = 0; j < nOvr; ++j )
            ProbeBand(GDALGetOverview(hBand, j), nExtraX, nExtraY);
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *buf, size_t len)
{
    VSILFILE* fp = VSIFileFromMemBuffer( "/vsimem/test.tar",
            reinterpret_cast<GByte*>(const_cast<uint8_t*>(buf)), len, FALSE );
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    int nExtraX = 0, nExtraY = 0;
    if( len >= 8 )
    {
        nExtraX = ReadI32LE(buf + len - 8);
        nExtraY = ReadI32LE(buf + len - 4);
    }

    // 1) Primary route for this harness: open read-only and query block
    // offset/size pseudo-metadata.
    {
        GDALDatasetH hDS = GDALOpen("/vsitar//vsimem/test.tar/in", GA_ReadOnly);
        if( hDS != NULL )
        {
            ProbeDataset(hDS, nExtraX, nExtraY);
            GDALClose(hDS);
        }
    }

    // 1b) Raw TIFF variant: if the input itself is a TIFF (not an archive),
    // probe it directly.
    if( len >= 4 &&
        ((buf[0] == 'I' && buf[1] == 'I') || (buf[0] == 'M' && buf[1] == 'M')) )
    {
        VSILFILE* fp2 = VSIFileFromMemBuffer( "/vsimem/raw.tif",
            reinterpret_cast<GByte*>(const_cast<uint8_t*>(buf)), len, FALSE );
        VSIFCloseL(fp2);
        GDALDatasetH hDS = GDALOpen("/vsimem/raw.tif", GA_ReadOnly);
        if( hDS != NULL )
        {
            ProbeDataset(hDS, nExtraX, nExtraY);
            GDALClose(hDS);
        }
        VSIUnlink("/vsimem/raw.tif");
    }

    // 2) Anchor: reference gdal_translate route (keeps the PoC meaningful).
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
        GDALTranslateOptions* psOptions = GDALTranslateOptionsNew(papszArgv, NULL);
        if( psOptions )
        {
            GDALDatasetH hSrcDS = GDALOpen( "/vsitar//vsimem/test.tar/in", GA_ReadOnly );
            if( hSrcDS != NULL )
            {
                GDALDatasetH hOutDS = GDALTranslate("/vsimem/out", hSrcDS,
                                                    psOptions, NULL);
                if( hOutDS )
                    GDALClose(hOutDS);
                GDALClose(hSrcDS);
            }
            GDALTranslateOptionsFree(psOptions);
        }
    }
    CSLDestroy(papszArgv);

    VSIUnlink("/vsimem/out");
    VSIUnlink("/vsimem/out.aux.xml");
    VSIUnlink("/vsimem/test.tar");

    CPLPopErrorHandler();
    return 0;
}