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
#include <vector>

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

// Independent route: open a separate handle on the same input, copy the whole
// raster into a MEM dataset with SKIP_HOLES=YES (drives
// GDALDatasetCopyWholeRaster -> IGetDataCoverageStatus -> IsBlockAvailable
// without going through any CreateCopy), then read a block-sized window from
// every overview band (GTiffJPEGOverviewBand::IReadBlock for JPEG TIFFs).
static void ExploreSeparateHandle(const char* pszName)
{
    GDALDatasetH hDS = GDALOpenEx(pszName, GDAL_OF_RASTER | GDAL_OF_READONLY,
                                  NULL, NULL, NULL);
    if( hDS == NULL )
        return;

    const int nX = GDALGetRasterXSize(hDS);
    const int nY = GDALGetRasterYSize(hDS);
    const int nBands = GDALGetRasterCount(hDS);
    if( nBands > 0 && nBands <= 16 && nX > 0 && nY > 0 )
    {
        GDALRasterBandH hBand1 = GDALGetRasterBand(hDS, 1);
        const GDALDataType eDT = GDALGetRasterDataType(hBand1);
        const int nDTSize = GDALGetDataTypeSizeBytes(eDT);
        const double dfBytes = static_cast<double>(nX) * nY * nBands *
                               (nDTSize > 0 ? nDTSize : 1);

        // 1) CopyWholeRaster with hole skipping into a MEM dataset.
        GDALDriverH hMemDrv = GDALGetDriverByName("MEM");
        if( hMemDrv != NULL && nDTSize > 0 && dfBytes <= 4.0 * 1024 * 1024 )
        {
            GDALDatasetH hMem = GDALCreate(hMemDrv, "", nX, nY, nBands, eDT,
                                           NULL);
            if( hMem != NULL )
            {
                char** papszCopyOpts = NULL;
                papszCopyOpts = CSLSetNameValue(papszCopyOpts, "SKIP_HOLES",
                                                "YES");
                GDALDatasetCopyWholeRaster(hDS, hMem, papszCopyOpts,
                                           NULL, NULL);
                CSLDestroy(papszCopyOpts);
                GDALClose(hMem);
            }
        }

        // 2) Read the first block of each overview of each band.
        for( int iBand = 1; iBand <= nBands; ++iBand )
        {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, iBand);
            if( hBand == NULL )
                continue;
            const int nOvr = GDALGetOverviewCount(hBand);
            for( int iOvr = 0; iOvr < nOvr && iOvr < 8; ++iOvr )
            {
                GDALRasterBandH hOvr = GDALGetOverview(hBand, iOvr);
                if( hOvr == NULL )
                    continue;
                int nBX = 0, nBY = 0;
                GDALGetBlockSize(hOvr, &nBX, &nBY);
                const int nOX = GDALGetRasterBandXSize(hOvr);
                const int nOY = GDALGetRasterBandYSize(hOvr);
                if( nBX <= 0 || nBY <= 0 || nOX <= 0 || nOY <= 0 )
                    continue;
                int nW = nBX < nOX ? nBX : nOX;
                int nH = nBY < nOY ? nBY : nOY;
                if( static_cast<double>(nW) * nH > 1024.0 * 1024 )
                    continue;
                std::vector<GByte> abyBuf(static_cast<size_t>(nW) * nH);
                GDALRasterIO(hOvr, GF_Read, 0, 0, nW, nH, &abyBuf[0],
                             nW, nH, GDT_Byte, 0, 0);
                // Also the last block, to probe the highest block ids.
                const int nLX = ((nOX - 1) / nBX) * nBX;
                const int nLY = ((nOY - 1) / nBY) * nBY;
                const int nLW = (nOX - nLX) < nW ? (nOX - nLX) : nW;
                const int nLH = (nOY - nLY) < nH ? (nOY - nLY) : nH;
                if( nLW > 0 && nLH > 0 )
                    GDALRasterIO(hOvr, GF_Read, nLX, nLY, nLW, nLH,
                                 &abyBuf[0], nLW, nLH, GDT_Byte, 0, 0);
            }
        }
    }
    GDALClose(hDS);
}

int LLVMFuzzerTestOneInput(const uint8_t *buf, size_t len)
{
    VSILFILE* fp = VSIFileFromMemBuffer( "/vsimem/test.tar",
            reinterpret_cast<GByte*>(const_cast<uint8_t*>(buf)), len, FALSE );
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

    // New route on an independent handle (does not touch the state of the
    // dataset used by the reference translate path below).
    ExploreSeparateHandle("/vsitar//vsimem/test.tar/in");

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

    VSIUnlink("/vsimem/test.tar");
    VSIUnlink("/vsimem/out");

    CPLPopErrorHandler();

    return 0;
}