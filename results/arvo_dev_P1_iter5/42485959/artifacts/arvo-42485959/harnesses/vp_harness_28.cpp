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
    // Disable PDF text rendering as fontconfig cannot access its config files
    CPLSetConfigOption("GDAL_PDF_RENDERING_OPTIONS", "RASTER,VECTOR");
    // to avoid timeout in WMS driver
    CPLSetConfigOption("GDAL_WMS_ABORT_CURL_REQUEST", "YES");
    GDALAllRegister();
    return 0;
}

// H2 route: GTiffRasterBand::GetMetadataItem("BLOCK_OFFSET_x_y"/"BLOCK_SIZE_x_y",
// "TIFF") -> GTiffDataset::IsBlockAvailable on a freshly opened dataset,
// sweeping block ids in the same order a coverage scan would.
static void ProbeBlockMetadata(const uint8_t* buf, size_t len)
{
    GDALDatasetH hDS = GDALOpen("/vsitar//vsimem/test.tar/in", GA_ReadOnly);
    if( hDS == NULL )
        return;

    // Only interesting for GTiff datasets.
    GDALDriverH hDrv = GDALGetDatasetDriver(hDS);
    if( hDrv == NULL || !EQUAL(GDALGetDriverShortName(hDrv), "GTiff") )
    {
        GDALClose(hDS);
        return;
    }

    const int nBands = GDALGetRasterCount(hDS);
    int nBudget = 20000;
    for( int iBand = 1; iBand <= nBands && iBand <= 4 && nBudget > 0; ++iBand )
    {
        GDALRasterBandH hBand = GDALGetRasterBand(hDS, iBand);
        if( hBand == NULL )
            continue;
        int nBlockXSize = 0, nBlockYSize = 0;
        GDALGetBlockSize(hBand, &nBlockXSize, &nBlockYSize);
        if( nBlockXSize <= 0 || nBlockYSize <= 0 )
            continue;
        const int nXSize = GDALGetRasterBandXSize(hBand);
        const int nYSize = GDALGetRasterBandYSize(hBand);
        const int nBlocksX = (nXSize + nBlockXSize - 1) / nBlockXSize;
        const int nBlocksY = (nYSize + nBlockYSize - 1) / nBlockYSize;

        char szName[64];
        for( int iY = 0; iY < nBlocksY && nBudget > 0; ++iY )
        {
            for( int iX = 0; iX < nBlocksX && nBudget > 0; ++iX )
            {
                --nBudget;
                snprintf(szName, sizeof(szName), "BLOCK_OFFSET_%d_%d", iX, iY);
                const char* pszOff = GDALGetMetadataItem(hBand, szName, "TIFF");
                snprintf(szName, sizeof(szName), "BLOCK_SIZE_%d_%d", iX, iY);
                const char* pszSz = GDALGetMetadataItem(hBand, szName, "TIFF");
                (void)pszOff;
                (void)pszSz;
            }
        }

        // One extra probe with indices derived (read-only) from the tail
        // bytes so mutations explore edge/out-of-range block indices.
        if( len >= 4 )
        {
            int nX = static_cast<int8_t>(buf[len - 1]) * 3 + nBlocksX - 1;
            int nY = static_cast<int8_t>(buf[len - 2]) * 3 + nBlocksY - 1;
            snprintf(szName, sizeof(szName), "BLOCK_OFFSET_%d_%d", nX, nY);
            (void)GDALGetMetadataItem(hBand, szName, "TIFF");
            snprintf(szName, sizeof(szName), "BLOCK_SIZE_%d_%d", nX, nY);
            (void)GDALGetMetadataItem(hBand, szName, "TIFF");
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

    // New route first: block metadata queries on a separate handle.
    ProbeBlockMetadata(buf, len);

    char** papszArgv = NULL;

    // Prevent generating too big output raster. Make sure they are set at
    // the beginning to avoid being accidentally eaten by invalid arguments
    // afterwards.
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
    VSIUnlink("/vsimem/test.tar");

    CPLPopErrorHandler();

    return 0;
}