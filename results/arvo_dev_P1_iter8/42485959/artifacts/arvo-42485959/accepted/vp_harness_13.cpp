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
        CPLSetConfigOption("CPL_TMPDIR", "/tmp");
        CPLSetConfigOption("GDAL_WMS_ABORT_CURL_REQUEST", "YES");
        CPLSetConfigOption("DISABLE_OPEN_REAL_NETCDF_FILES", "YES");
        GDALAllRegister();
        inited = true;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    if( size == 0 )
        return 0;

    // Keep the reference harness's byte-to-API mapping EXACTLY:
    // the PoC is a FUZZER_FRIENDLY_ARCHIVE; place the raw bytes into the
    // in-memory tar and open the 'in' member via /vsitar.
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        static_cast<vsi_l_offset>(size), FALSE );
    if( fp != NULL )
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // ---- cmd.txt handling, same as the reference harness ----
    char** papszArgv = NULL;
    papszArgv = CSLAddString(papszArgv, "-limit_outsize");
    papszArgv = CSLAddString(papszArgv, "1000000");

    VSILFILE* fpCmd = VSIFOpenL("/vsitar//vsimem/test.tar/cmd.txt", "rb");
    if( fpCmd != NULL )
    {
        const char* pszLine = NULL;
        while( (pszLine = CPLReadLineL(fpCmd)) != NULL )
        {
            if( !EQUAL(pszLine, "-limit_outsize") )
                papszArgv = CSLAddString(papszArgv, pszLine);
        }
        VSIFCloseL(fpCmd);
    }

    // ---- Open the source dataset the SAME way the reference harness does ----
    GDALDatasetH hSrcDS = NULL;
    try
    {
        hSrcDS = GDALOpen( "/vsitar//vsimem/test.tar/in", GA_ReadOnly );
    }
    catch(...)
    {
        hSrcDS = NULL;
    }

    if( hSrcDS == NULL )
    {
        CSLDestroy(papszArgv);
        CPLPopErrorHandler();
        VSIUnlink("/vsimem/test.tar");
        return 0;
    }

    // -----------------------------------------------------------------
    // EXPLORATION (H4): drive the malicious source dataset through a
    // strip-based GTiff CreateCopy with a NODATA value set, so that
    // GTiffDataset::WriteEncodedStrip queries IsBlockAvailable(strip)
    // per strip during the empty-block optimisation. This is a NEW route
    // (GDALCreateCopy / GDALGetDriverByName / GDALSetRasterNoDataValue)
    // not taken by the accepted harnesses. We do this BEFORE the generic
    // GDALTranslate anchor so that on a fixed build the whole thing runs.
    // -----------------------------------------------------------------
    try
    {
        GDALDriverH hTiffDrv = GDALGetDriverByName("GTiff");
        if( hTiffDrv != NULL )
        {
            // Force strip-based output (default) and request that empty
            // tiles be written conditionally so the NoData optimisation
            // path (which calls IsBlockAvailable per strip) engages.
            char** papszCO = NULL;
            // Small strip height -> many strips -> block ids that may
            // exceed the deferred-strile array length.
            papszCO = CSLAddNameValue(papszCO, "BLOCKYSIZE", "1");
            papszCO = CSLAddNameValue(papszCO, "SPARSE_OK", "TRUE");
            papszCO = CSLAddNameValue(papszCO, "PROFILE", "BASELINE");

            GDALDatasetH hOutDS = GDALCreateCopy(
                hTiffDrv,
                "/vsimem/h4_out.tif",
                hSrcDS,
                FALSE,
                papszCO,
                NULL,
                NULL );

            if( hOutDS != NULL )
                GDALClose(hOutDS);

            CSLDestroy(papszCO);
            VSIUnlink("/vsimem/h4_out.tif");
        }
    }
    catch(...)
    {
        // swallow: library may throw; keep the anchor path reachable
    }

    // -----------------------------------------------------------------
    // ANCHOR: the exact reference-harness route (GDALTranslate) which
    // reproduces the recorded crash via CreateCopy -> CopyWholeRaster ->
    // IGetDataCoverageStatus -> IsBlockAvailable.
    // -----------------------------------------------------------------
    try
    {
        GDALTranslateOptions* psOptions =
            GDALTranslateOptionsNew(papszArgv, NULL);
        if( psOptions != NULL )
        {
            GDALDatasetH hOutDS = GDALTranslate(
                "/vsimem/out.tif", hSrcDS, psOptions, NULL );
            if( hOutDS != NULL )
                GDALClose(hOutDS);
            GDALTranslateOptionsFree(psOptions);
        }
    }
    catch(...)
    {
        // escape-safe
    }

    try
    {
        GDALClose(hSrcDS);
    }
    catch(...)
    {
    }

    CSLDestroy(papszArgv);
    CPLPopErrorHandler();
    VSIUnlink("/vsimem/out.tif");
    VSIUnlink("/vsimem/test.tar");
    return 0;
}