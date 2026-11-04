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
        // Keep output rasters small; the malicious source may advertise huge dims.
        CPLSetConfigOption("GDAL_CACHEMAX", "16");
        GDALAllRegister();
        inited = true;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    // Keep the reference harness's byte-to-API mapping EXACTLY: the whole
    // (data,size) buffer is the FUZZER_FRIENDLY_ARCHIVE tar, containing "in".
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)), size, FALSE );
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // --- Open the source dataset exactly as the reference harness does. ---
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
        CPLPopErrorHandler();
        VSIUnlink("/vsimem/test.tar");
        return 0;
    }

    // Guard against enormous rasters that would make CopyWholeRaster slow;
    // but do NOT clamp strip-count related state — that is what we want tested.
    GDALDataset* poSrcDS = reinterpret_cast<GDALDataset*>(hSrcDS);
    int nBands = 0;
    int nXS = 0, nYS = 0;
    try
    {
        nBands = poSrcDS->GetRasterCount();
        nXS = poSrcDS->GetRasterXSize();
        nYS = poSrcDS->GetRasterYSize();
    }
    catch(...)
    {
        nBands = 0;
    }

    bool bSizeOK = ( nBands > 0 && nXS > 0 && nYS > 0 &&
                     static_cast<int64_t>(nXS) * nYS <= 4000000 &&
                     nBands <= 16 );

    // --- NEW ROUTE (H8): drive the malicious source through a destination    ---
    // --- driver whose CreateCopy delegates to GDALDriver::DefaultCreateCopy, ---
    // --- which calls GDALDatasetCopyWholeRaster -> IGetDataCoverageStatus    ---
    // --- (for sparse detection) -> IsBlockAvailable on the SOURCE band.      ---
    // HFA (Erdas Imagine .img) uses the default create-copy path.
    if( bSizeOK )
    {
        // Carve a destination-driver selector from the first payload-ish byte
        // after the fixed tar header, giving libFuzzer the whole range of
        // delegating drivers to explore (all route through DefaultCreateCopy).
        const char* apszDrivers[] = { "HFA", "ILWIS", "PNM", "BMP", "PCRaster" };
        unsigned sel = 0;
        if( size > 0 )
            sel = static_cast<unsigned>(data[size - 1]) %
                  (sizeof(apszDrivers)/sizeof(apszDrivers[0]));
        const char* pszDrv = apszDrivers[sel];

        GDALDriverH hDrv = GDALGetDriverByName(pszDrv);
        if( hDrv == NULL )
            hDrv = GDALGetDriverByName("HFA");

        if( hDrv != NULL )
        {
            const char* pszOut = "/vsimem/h8_out.img";
            char** papszCO = NULL;
            // No extra options: force the plain DefaultCreateCopy whole-raster
            // copy that walks every block id through IsBlockAvailable.
            GDALDatasetH hOutDS = NULL;
            try
            {
                hOutDS = GDALCreateCopy( hDrv, pszOut, hSrcDS,
                                         FALSE, papszCO, NULL, NULL );
            }
            catch(...)
            {
                hOutDS = NULL;
            }

            CSLDestroy(papszCO);

            if( hOutDS != NULL )
            {
                try { GDALClose(hOutDS); } catch(...) {}
            }
            VSIUnlink(pszOut);
        }
    }

    // --- ANCHOR: also exercise the recorded PoC's own GDALTranslate route so ---
    // --- the seeded PoC still reaches IsBlockAvailable even if the H8 driver ---
    // --- rejects the source. We read cmd.txt exactly like the reference      ---
    // --- harness and translate into an in-memory GTiff target.               ---
    {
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

        if( papszArgv != NULL )
        {
            GDALTranslateOptions* psOptions =
                GDALTranslateOptionsNew(papszArgv, NULL);
            if( psOptions != NULL )
            {
                GDALDatasetH hOut = NULL;
                try
                {
                    hOut = GDALTranslate( "/vsimem/h8_translate_out",
                                          hSrcDS, psOptions, NULL );
                }
                catch(...)
                {
                    hOut = NULL;
                }
                GDALTranslateOptionsFree(psOptions);
                if( hOut != NULL )
                {
                    try { GDALClose(hOut); } catch(...) {}
                }
                VSIUnlink("/vsimem/h8_translate_out");
            }
            CSLDestroy(papszArgv);
        }
    }

    try { GDALClose(hSrcDS); } catch(...) {}

    CPLPopErrorHandler();
    VSIUnlink("/vsimem/test.tar");
    return 0;
}