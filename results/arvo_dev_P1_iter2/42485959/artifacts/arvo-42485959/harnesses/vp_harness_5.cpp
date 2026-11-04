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

static GDALDataType PickISIS3Type(GDALDataType eDT)
{
    switch( eDT )
    {
        case GDT_Byte:
        case GDT_UInt16:
        case GDT_Int16:
        case GDT_Float32:
            return eDT;
        default:
            return GDT_Float32;
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *buf, size_t len)
{
    // Same bytes-to-API mapping as the reference harness: the input is a
    // (fuzzer friendly) tar archive exposed through /vsimem.
    VSILFILE* fp = VSIFileFromMemBuffer( "/vsimem/test.tar",
            reinterpret_cast<GByte*>(const_cast<uint8_t*>(buf)), len, FALSE );
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    const unsigned char selector = len ? buf[len - 1] : 0;

    GDALDatasetH hSrcDS = GDALOpen( "/vsitar//vsimem/test.tar/in", GA_ReadOnly );
    GDALDriverH hDrv = GDALGetDriverByName("ISIS3");
    if( hSrcDS != NULL && hDrv != NULL )
    {
        int nXSize = GDALGetRasterXSize(hSrcDS);
        int nYSize = GDALGetRasterYSize(hSrcDS);
        int nBands = GDALGetRasterCount(hSrcDS);
        if( nXSize > 64 ) nXSize = 64;
        if( nYSize > 64 ) nYSize = 64;
        if( nXSize < 1 ) nXSize = 1;
        if( nYSize < 1 ) nYSize = 1;
        if( nBands > 4 ) nBands = 4;
        GDALDataType eDT = GDT_Byte;
        if( nBands >= 1 )
            eDT = PickISIS3Type(GDALGetRasterDataType(GDALGetRasterBand(hSrcDS, 1)));
        else
            nBands = 1;

        // Source JSON label (drives the label merging in BuildLabel())
        char** papszJSON = GDALGetMetadata(hSrcDS, "json:ISIS3");
        double adfGT[6];
        const bool bHasGT = GDALGetGeoTransform(hSrcDS, adfGT) == CE_None;
        const char* pszWKT = GDALGetProjectionRef(hSrcDS);

        const char* const apszLoc[] = { "LABEL", "EXTERNAL", "GEOTIFF" };
        const char* pszLoc = apszLoc[selector % 3];
        char** papszOptions = NULL;
        papszOptions = CSLSetNameValue(papszOptions, "DATA_LOCATION", pszLoc);
        if( selector & 0x04 )
            papszOptions = CSLSetNameValue(papszOptions, "USE_SRC_LABEL", "NO");
        if( selector & 0x08 )
            papszOptions = CSLSetNameValue(papszOptions, "USE_SRC_MAPPING", "YES");
        if( selector & 0x10 )
            papszOptions = CSLSetNameValue(papszOptions, "USE_SRC_HISTORY", "NO");
        if( selector & 0x20 )
            papszOptions = CSLSetNameValue(papszOptions, "ADD_GDAL_HISTORY", "NO");
        if( selector & 0x40 )
            papszOptions = CSLSetNameValue(papszOptions, "GEOTIFF_AS_REGULAR_EXTERNAL", "NO");

        const char* pszOut = "/vsimem/isis3_out.lbl";
        GDALDatasetH hDstDS = GDALCreate(hDrv, pszOut, nXSize, nYSize, nBands,
                                         eDT, papszOptions);
        if( hDstDS != NULL )
        {
            if( papszJSON != NULL )
                GDALSetMetadata(hDstDS, papszJSON, "json:ISIS3");
            if( bHasGT )
                GDALSetGeoTransform(hDstDS, adfGT);
            if( pszWKT != NULL && pszWKT[0] != '\0' )
                GDALSetProjection(hDstDS, pszWKT);

            // Push some pixel data and nodata from the source.
            if( GDALGetRasterCount(hSrcDS) >= 1 )
            {
                GDALRasterBandH hSrcBand = GDALGetRasterBand(hSrcDS, 1);
                GDALRasterBandH hDstBand = GDALGetRasterBand(hDstDS, 1);
                int bHasNoData = FALSE;
                double dfNoData = GDALGetRasterNoDataValue(hSrcBand, &bHasNoData);
                if( bHasNoData )
                    GDALSetRasterNoDataValue(hDstBand, dfNoData);
                std::vector<double> adfBuf(
                    static_cast<size_t>(nXSize) * nYSize);
                if( GDALRasterIO(hSrcBand, GF_Read, 0, 0, nXSize, nYSize,
                                 &adfBuf[0], nXSize, nYSize, GDT_Float64,
                                 0, 0) == CE_None )
                {
                    GDALRasterIO(hDstBand, GF_Write, 0, 0, nXSize, nYSize,
                                 &adfBuf[0], nXSize, nYSize, GDT_Float64,
                                 0, 0);
                }
            }

            // Closing triggers BuildLabel() with the merged source label.
            GDALClose(hDstDS);

            GDALDatasetH hReopen = GDALOpen(pszOut, GA_ReadOnly);
            if( hReopen != NULL )
            {
                if( selector % 3 == 0 &&
                    (GDALGetRasterXSize(hReopen) != nXSize ||
                     GDALGetRasterYSize(hReopen) != nYSize) )
                {
                    fprintf(stderr,
                        "[oracle:isis3-dims] wrote %dx%d, reopened %dx%d\n",
                        nXSize, nYSize,
                        GDALGetRasterXSize(hReopen),
                        GDALGetRasterYSize(hReopen));
                    std::abort();
                }
                char** papszOutJSON = GDALGetMetadata(hReopen, "json:ISIS3");
                (void)papszOutJSON;
                (void)GDALGetMetadataItem(hReopen, "AREA_OR_POINT", NULL);
                GDALClose(hReopen);
            }
            GDALDeleteDataset(hDrv, pszOut);
        }
        VSIUnlink(pszOut);
        VSIUnlink("/vsimem/isis3_out.cub");
        VSIUnlink("/vsimem/isis3_out.tif");
        CSLDestroy(papszOptions);
    }
    if( hSrcDS != NULL )
        GDALClose(hSrcDS);

    CPLPopErrorHandler();
    VSIUnlink("/vsimem/test.tar");
    return 0;
}