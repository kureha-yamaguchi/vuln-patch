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

static void CleanupISIS3Out()
{
    VSIUnlink("/vsimem/isis3_out.lbl");
    VSIUnlink("/vsimem/isis3_out.cub");
    VSIUnlink("/vsimem/isis3_out.tif");
    VSIUnlink("/vsimem/isis3_out.lbl.aux.xml");
    VSIUnlink("/vsimem/isis3_out2.lbl");
    VSIUnlink("/vsimem/isis3_out2.cub");
    VSIUnlink("/vsimem/isis3_out2.tif");
}

// Export the source dataset to ISIS3 to drive ISIS3Dataset::BuildLabel and
// the CPLJsonObject operator[]/insert/add/operator= machinery.
static void ExploreISIS3Export(GDALDatasetH hSrcDS, uint8_t selector)
{
    const int nX = GDALGetRasterXSize(hSrcDS);
    const int nY = GDALGetRasterYSize(hSrcDS);
    const int nBands = GDALGetRasterCount(hSrcDS);
    if( nBands <= 0 || nX <= 0 || nY <= 0 )
        return;
    const double dfPixels = static_cast<double>(nX) * nY * nBands;
    if( dfPixels > 4.0e6 )
        return;

    // Touch the JSON metadata of the source (non-null only for ISIS3 sources).
    char** papszJson = GDALGetMetadata(hSrcDS, "json:ISIS3");
    (void)papszJson;

    char** papszArgv = NULL;
    papszArgv = CSLAddString(papszArgv, "-limit_outsize");
    papszArgv = CSLAddString(papszArgv, "1000000");
    papszArgv = CSLAddString(papszArgv, "-of");
    papszArgv = CSLAddString(papszArgv, "ISIS3");

    GDALRasterBandH hBand = GDALGetRasterBand(hSrcDS, 1);
    GDALDataType eDT = hBand ? GDALGetRasterDataType(hBand) : GDT_Byte;
    if( eDT != GDT_Byte && eDT != GDT_UInt16 && eDT != GDT_Int16 &&
        eDT != GDT_Float32 )
    {
        papszArgv = CSLAddString(papszArgv, "-ot");
        papszArgv = CSLAddString(papszArgv, "Float32");
    }

    const char* const apszLoc[] = { "LABEL", "EXTERNAL", "GEOTIFF" };
    papszArgv = CSLAddString(papszArgv, "-co");
    papszArgv = CSLAddString(papszArgv,
        CPLSPrintf("DATA_LOCATION=%s", apszLoc[selector % 3]));
    if( selector & 0x4 )
    {
        papszArgv = CSLAddString(papszArgv, "-co");
        papszArgv = CSLAddString(papszArgv, "WRITE_BOUNDING_DEGREES=NO");
    }
    if( selector & 0x8 )
    {
        papszArgv = CSLAddString(papszArgv, "-co");
        papszArgv = CSLAddString(papszArgv, "USE_SRC_LABEL=NO");
    }
    if( selector & 0x10 )
    {
        papszArgv = CSLAddString(papszArgv, "-co");
        papszArgv = CSLAddString(papszArgv, "USE_SRC_MAPPING=YES");
    }
    if( selector & 0x20 )
    {
        papszArgv = CSLAddString(papszArgv, "-co");
        papszArgv = CSLAddString(papszArgv, "USE_SRC_HISTORY=NO");
    }

    GDALTranslateOptions* psOptions = GDALTranslateOptionsNew(papszArgv, NULL);
    CSLDestroy(papszArgv);
    if( psOptions == NULL )
        return;

    int bUsageError = FALSE;
    GDALDatasetH hOut = GDALTranslate("/vsimem/isis3_out.lbl", hSrcDS,
                                      psOptions, &bUsageError);
    GDALTranslateOptionsFree(psOptions);
    if( hOut == NULL )
    {
        CleanupISIS3Out();
        return;
    }
    const int nOutX = GDALGetRasterXSize(hOut);
    const int nOutY = GDALGetRasterYSize(hOut);
    const int nOutBands = GDALGetRasterCount(hOut);
    char** papszOutJson = GDALGetMetadata(hOut, "json:ISIS3");
    (void)papszOutJson;
    GDALClose(hOut);

    if( nOutX != nX || nOutY != nY || nOutBands != nBands )
    {
        fprintf(stderr, "[oracle:isis3_translate_dims] src %dx%dx%d out %dx%dx%d\n",
                nX, nY, nBands, nOutX, nOutY, nOutBands);
        std::abort();
    }

    // Re-open the written label: it must describe the same raster.
    GDALDatasetH hReopen = GDALOpen("/vsimem/isis3_out.lbl", GA_ReadOnly);
    if( hReopen != NULL )
    {
        const int rX = GDALGetRasterXSize(hReopen);
        const int rY = GDALGetRasterYSize(hReopen);
        const int rB = GDALGetRasterCount(hReopen);
        if( rX != nX || rY != nY || rB != nBands )
        {
            fprintf(stderr, "[oracle:isis3_reopen_dims] src %dx%dx%d reopened %dx%dx%d\n",
                    nX, nY, nBands, rX, rY, rB);
            std::abort();
        }
        // Second generation: ISIS3 -> ISIS3 goes through the source-label
        // merging branch of BuildLabel (operator[], insert, operator=).
        char** papszArgv2 = NULL;
        papszArgv2 = CSLAddString(papszArgv2, "-of");
        papszArgv2 = CSLAddString(papszArgv2, "ISIS3");
        GDALTranslateOptions* psOpt2 = GDALTranslateOptionsNew(papszArgv2, NULL);
        CSLDestroy(papszArgv2);
        if( psOpt2 )
        {
            GDALDatasetH hOut2 = GDALTranslate("/vsimem/isis3_out2.lbl",
                                               hReopen, psOpt2, NULL);
            GDALTranslateOptionsFree(psOpt2);
            if( hOut2 )
            {
                char** papszJ2 = GDALGetMetadata(hOut2, "json:ISIS3");
                (void)papszJ2;
                GDALClose(hOut2);
            }
        }
        GDALClose(hReopen);
    }
    CleanupISIS3Out();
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

    const uint8_t selector = len ? buf[len - 1] : 0;

    if( papszArgv != NULL )
    {
        GDALTranslateOptions* psOptions = GDALTranslateOptionsNew(papszArgv, NULL);
        if( psOptions )
        {
            GDALDatasetH hSrcDS = GDALOpen( "/vsitar//vsimem/test.tar/in", GA_ReadOnly );
            if( hSrcDS != NULL )
            {
                // Explore first: ISIS3 export path (BuildLabel & JSON objects).
                ExploreISIS3Export(hSrcDS, selector);

                // Anchor: the generic translation the reference harness does.
                GDALDataset* poSrcDS = reinterpret_cast<GDALDataset*>(hSrcDS);
                vsi_l_offset nSize =
                    static_cast<vsi_l_offset>(poSrcDS->GetRasterCount()) *
                    poSrcDS->GetRasterXSize() *
                    poSrcDS->GetRasterYSize();
                if( poSrcDS->GetRasterCount() )
                    nSize *= GDALGetDataTypeSizeBytes(
                        poSrcDS->GetRasterBand(1)->GetRasterDataType());
                if( nSize < 10 * 1024 * 1024 )
                {
                    GDALDatasetH hOutDS = GDALTranslate("/vsimem/out", hSrcDS,
                                                        psOptions, NULL);
                    if( hOutDS )
                        GDALClose(hOutDS);
                }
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