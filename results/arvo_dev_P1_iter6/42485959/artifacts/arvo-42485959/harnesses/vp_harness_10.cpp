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
    static bool bInit = false;
    if( !bInit )
    {
        CPLSetConfigOption("CPL_TMPDIR", "/tmp");
        CPLSetConfigOption("GDAL_WMS_ABORT_CURL_REQUEST", "YES");
        CPLSetConfigOption("GDAL_PDF_RENDERING_OPTIONS", "RASTER,VECTOR");
        GDALAllRegister();
        bInit = true;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    if( size < 1 )
        return 0;

    // Carve one control byte: choose an output driver that routes through
    // GDALDriver::DefaultCreateCopy -> GDALDatasetCopyWholeRaster
    // (i.e. NOT GTiff, which overrides CreateCopy). The fuzzer owns this.
    const uint8_t sel = data[0];
    const uint8_t *payload = data + 1;
    size_t payload_len = size - 1;

    // Candidate output drivers whose CreateCopy is DefaultCreateCopy
    // (generic whole-raster copy path). All are registered by GDALAllRegister.
    static const char* const apszDrivers[] = {
        "HFA",       // Erdas Imagine .img
        "ISIS3",     // PDS/ISIS3
        "IDRISI",    // Idrisi .rst
        "MRF",       // Meta Raster Format
        "PNM",       // Portable anymap
        "BMP",       // Windows bitmap
        "ILWIS",     // ILWIS
        "GSBG",      // Golden Software Binary Grid
    };
    const int nDrivers = (int)(sizeof(apszDrivers)/sizeof(apszDrivers[0]));
    const char* pszOutDrv = apszDrivers[sel % nDrivers];

    // Build the in-memory tar container exactly the way the reference harness
    // consumes it: the fuzz payload IS the FUZZER_FRIENDLY_ARCHIVE blob that
    // contains "in" (the crafted TIFF) and optionally "cmd.txt".
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/h7.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(payload)),
        payload_len, FALSE );
    if( fp == NULL )
        return 0;
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Open the source raster from the archive, same path as the reference.
    GDALDatasetH hSrcDS = GDALOpen("/vsitar//vsimem/h7.tar/in", GA_ReadOnly);

    if( hSrcDS != NULL )
    {
        // ---- Oracle / real-work route BEFORE the anchored CreateCopy. ----
        // Walk the source block coverage status (which itself goes
        // IGetDataCoverageStatus -> IsBlockAvailable) and sanity-check the
        // reported percentage is a legal value. This exercises the region on
        // the fixed build (where the crash is gone) and catches a fix that
        // merely clamps the array index but returns nonsense coverage.
        GDALDataset* poSrcDS = reinterpret_cast<GDALDataset*>(hSrcDS);
        const int nBands = poSrcDS->GetRasterCount();
        const int nXSize = poSrcDS->GetRasterXSize();
        const int nYSize = poSrcDS->GetRasterYSize();

        // Guard against absurd sizes that would make the generic copy loop
        // slow; the fuzzer still owns the values so we only skip the copy, not
        // the coverage probe.
        const bool bReasonable =
            nBands > 0 && nBands < 64 &&
            nXSize > 0 && nXSize < 100000 &&
            nYSize > 0 && nYSize < 100000;

        if( nBands > 0 && nXSize > 0 && nYSize > 0 )
        {
            GDALRasterBand* poBand = poSrcDS->GetRasterBand(1);
            if( poBand != NULL )
            {
                double dfPct = 0.0;
                int nStatus = poBand->GetDataCoverageStatus(
                    0, 0, nXSize, nYSize, 0, &dfPct);
                (void)nStatus;
                // dfPct must be in [0,100] or the sentinel -1.0 (mask-stop).
                if( dfPct != -1.0 && (dfPct < -0.001 || dfPct > 100.001) )
                {
                    fprintf(stderr,
                        "[oracle:coverage_pct] GetDataCoverageStatus returned "
                        "out-of-range data percent %f\n", dfPct);
                    std::abort();
                }
            }
        }

        if( bReasonable )
        {
            // ---- Anchored route: force DefaultCreateCopy path. ----
            // -of <non-GTiff> makes GDALTranslate -> GDALCreateCopy ->
            // GDALDriver::CreateCopy -> DefaultCreateCopy ->
            // GDALDatasetCopyWholeRaster, which walks every source block id and
            // calls IGetDataCoverageStatus / IReadBlock -> IsBlockAvailable.
            char** papszArgv = NULL;
            papszArgv = CSLAddString(papszArgv, "-limit_outsize");
            papszArgv = CSLAddString(papszArgv, "1000000");
            papszArgv = CSLAddString(papszArgv, "-of");
            papszArgv = CSLAddString(papszArgv, pszOutDrv);

            // Also honour an embedded cmd.txt if present (keeps PoC-shaped
            // archives meaningful) but never let it override our output driver
            // or the outsize limit.
            VSILFILE* fpCmd =
                VSIFOpenL("/vsitar//vsimem/h7.tar/cmd.txt", "rb");
            if( fpCmd != NULL )
            {
                const char* pszLine = NULL;
                while( (pszLine = CPLReadLineL(fpCmd)) != NULL )
                {
                    if( EQUAL(pszLine, "-limit_outsize") ||
                        EQUAL(pszLine, "-of") )
                        continue;
                    papszArgv = CSLAddString(papszArgv, pszLine);
                }
                VSIFCloseL(fpCmd);
            }

            GDALTranslateOptions* psOptions =
                GDALTranslateOptionsNew(papszArgv, NULL);
            if( psOptions != NULL )
            {
                const char* pszDest = "/vsimem/h7_out.dat";
                int bUsageError = FALSE;
                GDALDatasetH hOutDS =
                    GDALTranslate(pszDest, hSrcDS, psOptions, &bUsageError);
                if( hOutDS != NULL )
                    GDALClose(hOutDS);
                GDALTranslateOptionsFree(psOptions);
                VSIUnlink(pszDest);
            }

            CSLDestroy(papszArgv);
        }

        GDALClose(hSrcDS);
    }

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/h7.tar");
    return 0;
}