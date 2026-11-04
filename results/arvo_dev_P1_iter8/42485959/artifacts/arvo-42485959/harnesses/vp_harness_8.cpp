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

static void EnsureInit()
{
    static bool inited = false;
    if( !inited )
    {
        CPLSetConfigOption("GDAL_DATA", "/tmp");
        CPLSetConfigOption("CPL_TMPDIR", "/tmp");
        CPLSetConfigOption("DISABLE_OPEN_REAL_NETCDF_FILES", "YES");
        CPLSetConfigOption("GDAL_PDF_RENDERING_OPTIONS", "RASTER,VECTOR");
        CPLSetConfigOption("GDAL_WMS_ABORT_CURL_REQUEST", "YES");
        GDALAllRegister();
        inited = true;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    // Replicate the reference harness byte-to-API mapping EXACTLY:
    // the whole (data,size) buffer is dropped into /vsimem/test.tar as a
    // FUZZER_FRIENDLY_ARCHIVE, exposing /vsitar//vsimem/test.tar/in (and
    // optionally cmd.txt). This is what makes the recorded PoC a valid seed.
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

    // EXPLORATION (H4): drive the source band through a strip-based GTiff
    // CreateCopy with a no-data value set, so the empty-block optimization
    // calls WriteEncodedStrip -> IsBlockAvailable(strip) per strip, indexing
    // the (possibly short) deferred-strile arrays. This is a different route
    // into IsBlockAvailable than CopyWholeRaster's IGetDataCoverageStatus.
    GDALDatasetH hSrcDS = GDALOpen( "/vsitar//vsimem/test.tar/in", GA_ReadOnly );
    if( hSrcDS != NULL )
    {
        GDALDriverH hGTiff = GDALGetDriverByName("GTiff");
        if( hGTiff != NULL )
        {
            // Carve a fuzzer-controlled nodata value from the tail bytes so
            // the empty-tile optimization branch is exercised with arbitrary
            // values (do not clamp).
            double dfNoData = 0.0;
            if( size >= sizeof(double) )
                memcpy(&dfNoData, data + size - sizeof(double), sizeof(double));

            char nodataStr[64];
            snprintf(nodataStr, sizeof(nodataStr), "%.17g", dfNoData);

            char** papszCO = NULL;
            // Default (non-tiled) output -> strip-based GTiff -> WriteEncodedStrip.
            papszCO = CSLSetNameValue(papszCO, "TILED", "NO");
            // Ensure compression NONE so the empty-block path and strip
            // handling stay on the common route.
            papszCO = CSLSetNameValue(papszCO, "COMPRESS", "NONE");

            // Setting NODATA via creation options is not universal; instead we
            // route through GDALTranslate with -a_nodata so WriteNoDataValue
            // marks bWriteEmptyTiles / nodata and the strip optimization fires.
            char** papszTrArgv = CSLDuplicate(papszArgv);
            papszTrArgv = CSLAddString(papszTrArgv, "-of");
            papszTrArgv = CSLAddString(papszTrArgv, "GTiff");
            papszTrArgv = CSLAddString(papszTrArgv, "-a_nodata");
            papszTrArgv = CSLAddString(papszTrArgv, nodataStr);
            papszTrArgv = CSLAddString(papszTrArgv, "-co");
            papszTrArgv = CSLAddString(papszTrArgv, "TILED=NO");
            papszTrArgv = CSLAddString(papszTrArgv, "-co");
            papszTrArgv = CSLAddString(papszTrArgv, "SPARSE_OK=TRUE");

            GDALTranslateOptions* psStripOpt =
                GDALTranslateOptionsNew(papszTrArgv, NULL);
            if( psStripOpt )
            {
                int bUsageError = FALSE;
                GDALDatasetH hOutStrip = GDALTranslate(
                    "/vsimem/out_strip.tif", hSrcDS, psStripOpt, &bUsageError);
                if( hOutStrip != NULL )
                    GDALClose(hOutStrip);
                GDALTranslateOptionsFree(psStripOpt);
            }
            CSLDestroy(papszTrArgv);
            CSLDestroy(papszCO);
            VSIUnlink("/vsimem/out_strip.tif");
        }
        GDALClose(hSrcDS);
    }

    // ANCHOR: reproduce the original route (generic translate) last, so that on
    // a fixed build the exploration above still runs. This keeps the PoC seed
    // valid for the recorded crash site.
    if( papszArgv != NULL )
    {
        GDALTranslateOptions* psOptions = GDALTranslateOptionsNew(papszArgv, NULL);
        if( psOptions )
        {
            GDALDatasetH hSrcDS2 = GDALOpen( "/vsitar//vsimem/test.tar/in", GA_ReadOnly );
            if( hSrcDS2 != NULL )
            {
                int bUsageError = FALSE;
                GDALDatasetH hOutDS = GDALTranslate(
                    "/vsimem/out.tif", hSrcDS2, psOptions, &bUsageError);
                if( hOutDS != NULL )
                    GDALClose(hOutDS);
                GDALClose(hSrcDS2);
                VSIUnlink("/vsimem/out.tif");
            }
            GDALTranslateOptionsFree(psOptions);
        }
    }

    CSLDestroy(papszArgv);
    CPLPopErrorHandler();
    VSIUnlink("/vsimem/test.tar");

    return 0;
}