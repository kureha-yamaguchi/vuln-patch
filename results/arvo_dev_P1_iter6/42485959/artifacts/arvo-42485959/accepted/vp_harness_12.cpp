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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

static void DoInit()
{
    static bool bInit = false;
    if( bInit )
        return;
    bInit = true;
    CPLSetConfigOption("GDAL_DATA", "/tmp");
    CPLSetConfigOption("CPL_TMPDIR", "/tmp");
    CPLSetConfigOption("DISABLE_OPEN_REAL_NETCDF_FILES", "YES");
    CPLSetConfigOption("GDAL_PDF_RENDERING_OPTIONS", "RASTER,VECTOR");
    CPLSetConfigOption("GDAL_WMS_ABORT_CURL_REQUEST", "YES");
    GDALAllRegister();
}

// Translate the source dataset into an output driver that forces
// GDALDriver::DefaultCreateCopy -> GDALDatasetCopyWholeRaster, which iterates
// every block id and calls IGetDataCoverageStatus -> IsBlockAvailable.
static void TranslateTo(GDALDatasetH hSrcDS, const char* pszDriver,
                        const char* pszExt)
{
    char** papszArgv = NULL;
    // Keep the output small as the reference harness does.
    papszArgv = CSLAddString(papszArgv, "-limit_outsize");
    papszArgv = CSLAddString(papszArgv, "1000000");
    papszArgv = CSLAddString(papszArgv, "-of");
    papszArgv = CSLAddString(papszArgv, pszDriver);

    GDALTranslateOptions* psOptions =
        GDALTranslateOptionsNew(papszArgv, NULL);
    if( psOptions )
    {
        CPLString osDest;
        osDest.Printf("/vsimem/out_%s.%s", pszDriver, pszExt);
        int bUsageError = FALSE;
        GDALDatasetH hOutDS = GDALTranslate(osDest.c_str(), hSrcDS,
                                            psOptions, &bUsageError);
        if( hOutDS != NULL )
            GDALClose(hOutDS);
        GDALTranslateOptionsFree(psOptions);
        VSIUnlink(osDest.c_str());
    }
    CSLDestroy(papszArgv);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    DoInit();

    // Keep the reference harness' byte-to-API mapping EXACTLY: splice the
    // whole (data,size) buffer into a /vsimem TAR and open "in" from it.
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        size, FALSE );
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Allow the embedded cmd.txt to supply extra options, like the reference
    // harness, but we keep our own forced -of path separate so the PoC still
    // drives the source parse the same way.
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

    GDALDatasetH hSrcDS = GDALOpen( "/vsitar//vsimem/test.tar/in", GA_ReadOnly );
    if( hSrcDS != NULL )
    {
        // ---- NEW ROUTE (H7): drive the same parsed TIFF through
        // DefaultCreateCopy -> GDALDatasetCopyWholeRaster, which walks every
        // source block and calls IGetDataCoverageStatus -> IsBlockAvailable.
        // We pick output drivers whose CreateCopy delegates to the generic
        // whole-raster copy (not GTiff's own CreateCopy), so the copy loop
        // itself indexes the possibly-undersized deferred strip arrays.

        // 1) MEM: DefaultCreateCopy, in-memory, cheap, walks all blocks.
        TranslateTo(hSrcDS, "MEM", "mem");

        // 2) HFA (Erdas Imagine): DefaultCreateCopy -> CopyWholeRaster via a
        //    different output driver, a distinct route into the same region.
        TranslateTo(hSrcDS, "HFA", "img");

        // 3) ISIS3: another DefaultCreateCopy-routing driver.
        TranslateTo(hSrcDS, "ISIS3", "lbl");

        // 4) As a last pass, exercise the embedded-cmd translate the same way
        //    the reference harness does, so the recorded PoC's own anchored
        //    path (GTiff::CreateCopy when cmd.txt forces -of GTiff) also runs.
        if( papszArgv != NULL )
        {
            GDALTranslateOptions* psOptions =
                GDALTranslateOptionsNew(papszArgv, NULL);
            if( psOptions )
            {
                int bUsageError = FALSE;
                GDALDatasetH hOutDS = GDALTranslate("/vsimem/out_cmd",
                                                    hSrcDS, psOptions,
                                                    &bUsageError);
                if( hOutDS != NULL )
                    GDALClose(hOutDS);
                GDALTranslateOptionsFree(psOptions);
                VSIUnlink("/vsimem/out_cmd");
            }
        }

        GDALClose(hSrcDS);
    }

    CSLDestroy(papszArgv);

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/test.tar");

    return 0;
}