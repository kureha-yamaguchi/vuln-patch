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

// New route: open via GDALOpenEx, enumerate metadata domains, run GDALInfo,
// then create an ISIS3 dataset through GDALCreate (not CreateCopy), push the
// source's json:ISIS3 label and georeferencing into it, write pixels and
// close it so ISIS3Dataset::BuildLabel runs on the non-CreateCopy path,
// then reopen it and read the label back.
static void ExploreISIS3Route(GDALDatasetH hSrcDS, uint8_t selector)
{
    char** papszDomains = GDALGetMetadataDomainList(hSrcDS);
    for( int i = 0; papszDomains && papszDomains[i]; ++i )
    {
        char** papszMD = GDALGetMetadata(hSrcDS, papszDomains[i]);
        (void)papszMD;
    }
    CSLDestroy(papszDomains);

    char** papszInfoArgs = NULL;
    papszInfoArgs = CSLAddString(papszInfoArgs, "-json");
    papszInfoArgs = CSLAddString(papszInfoArgs, "-mdd");
    papszInfoArgs = CSLAddString(papszInfoArgs, "all");
    GDALInfoOptions* psInfoOptions = GDALInfoOptionsNew(papszInfoArgs, NULL);
    CSLDestroy(papszInfoArgs);
    if( psInfoOptions )
    {
        char* pszInfo = GDALInfo(hSrcDS, psInfoOptions);
        CPLFree(pszInfo);
        GDALInfoOptionsFree(psInfoOptions);
    }

    const int nBands = GDALGetRasterCount(hSrcDS);
    const int nX = GDALGetRasterXSize(hSrcDS);
    const int nY = GDALGetRasterYSize(hSrcDS);
    if( nBands <= 0 || nBands > 10 || nX <= 0 || nY <= 0 ||
        nX > 4096 || nY > 4096 ||
        static_cast<GIntBig>(nX) * nY * nBands > 1000000 )
        return;

    GDALRasterBandH hSrcBand = GDALGetRasterBand(hSrcDS, 1);
    GDALDataType eDT = GDALGetRasterDataType(hSrcBand);

    GDALDriverH hDrv = GDALGetDriverByName("ISIS3");
    if( hDrv == NULL )
        return;

    char** papszCO = NULL;
    switch( selector % 3 )
    {
        case 0: papszCO = CSLSetNameValue(papszCO, "DATA_LOCATION", "LABEL"); break;
        case 1: papszCO = CSLSetNameValue(papszCO, "DATA_LOCATION", "EXTERNAL"); break;
        default: papszCO = CSLSetNameValue(papszCO, "DATA_LOCATION", "GEOTIFF"); break;
    }
    papszCO = CSLSetNameValue(papszCO, "USE_SRC_LABEL",
                              (selector & 4) ? "NO" : "YES");
    if( selector & 8 )
        papszCO = CSLSetNameValue(papszCO, "ADD_GDAL_HISTORY", "NO");

    const char* pszOut = "/vsimem/isis3_out.lbl";
    GDALDatasetH hDstDS = GDALCreate(hDrv, pszOut, nX, nY, nBands, eDT, papszCO);
    CSLDestroy(papszCO);
    if( hDstDS == NULL )
        return;

    char** papszLabel = GDALGetMetadata(hSrcDS, "json:ISIS3");
    if( papszLabel )
        GDALSetMetadata(hDstDS, papszLabel, "json:ISIS3");

    double adfGT[6];
    if( GDALGetGeoTransform(hSrcDS, adfGT) == CE_None )
        GDALSetGeoTransform(hDstDS, adfGT);
    const char* pszWKT = GDALGetProjectionRef(hSrcDS);
    if( pszWKT && pszWKT[0] )
        GDALSetProjection(hDstDS, pszWKT);

    const int nDTSize = GDALGetDataTypeSizeBytes(eDT);
    if( nDTSize > 0 )
    {
        std::vector<GByte> abyLine(static_cast<size_t>(nX) * nDTSize);
        const int nLines = nY < 4 ? nY : 4;
        for( int iBand = 1; iBand <= nBands; ++iBand )
        {
            GDALRasterBandH hS = GDALGetRasterBand(hSrcDS, iBand);
            GDALRasterBandH hD = GDALGetRasterBand(hDstDS, iBand);
            if( !hS || !hD ) continue;
            for( int iLine = 0; iLine < nLines; ++iLine )
            {
                if( GDALRasterIO(hS, GF_Read, 0, iLine, nX, 1, &abyLine[0],
                                 nX, 1, eDT, 0, 0) != CE_None )
                    memset(&abyLine[0], 0, abyLine.size());
                GDALRasterIO(hD, GF_Write, 0, iLine, nX, 1, &abyLine[0],
                             nX, 1, eDT, 0, 0);
            }
        }
    }

    // Read back the label while the dataset is still in update mode
    // (exercises label building before close).
    char** papszBuilt = GDALGetMetadata(hDstDS, "json:ISIS3");
    (void)papszBuilt;
    GDALClose(hDstDS);

    GDALDatasetH hReopen = GDALOpenEx(pszOut, GDAL_OF_RASTER, NULL, NULL, NULL);
    if( hReopen )
    {
        char** papszRe = GDALGetMetadata(hReopen, "json:ISIS3");
        (void)papszRe;
        GDALClose(hReopen);
    }
    GDALDeleteDataset(hDrv, pszOut);
    VSIUnlink(pszOut);
    VSIUnlink("/vsimem/isis3_out.cub");
    VSIUnlink("/vsimem/isis3_out.tif");
}

int LLVMFuzzerTestOneInput(const uint8_t *buf, size_t len)
{
    VSILFILE* fp = VSIFileFromMemBuffer( "/vsimem/test.tar",
            reinterpret_cast<GByte*>(const_cast<uint8_t*>(buf)), len, FALSE );
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    const uint8_t selector = len ? buf[len - 1] : 0;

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

    // New route first: GDALOpenEx + ISIS3 GDALCreate path.
    {
        GDALDatasetH hSrcDS = GDALOpenEx("/vsitar//vsimem/test.tar/in",
                                         GDAL_OF_RASTER, NULL, NULL, NULL);
        if( hSrcDS != NULL )
        {
            ExploreISIS3Route(hSrcDS, selector);
            GDALClose(hSrcDS);
        }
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
                {
                    GDALDriverH hOutDrv = GDALGetDatasetDriver(hOutDS);
                    GDALClose(hOutDS);
                    if( hOutDrv )
                        GDALDeleteDataset(hOutDrv, "/vsimem/out");
                }
                GDALClose(hSrcDS);
            }
            GDALTranslateOptionsFree(psOptions);
        }
        CSLDestroy(papszArgv);
    }

    CPLPopErrorHandler();
    VSIUnlink("/vsimem/out");
    VSIUnlink("/vsimem/test.tar");

    return 0;
}