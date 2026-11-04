/******************************************************************************
 * Sibling-bug harness for the ISIS3 driver JSON/label path in GDAL.
 *
 * ROOT CAUSE (from the crash report): the ISIS3 driver's CPLJsonObject
 * machinery (isis3dataset.cpp) builds and manipulates JSON-like label
 * structures when a dataset is opened AND when it is translated/created
 * (ISIS3Dataset::BuildLabel). The recorded PoC is a FUZZER_FRIENDLY_ARCHIVE
 * holding an "in" member that is parsed as a raster, driven via
 * GDALTranslate. The reference harness only ever calls GDALTranslate with
 * whatever args appear in cmd.txt; here we additionally force the ISIS3
 * driver's label-building / creation path (BuildLabel and the
 * operator[]/insert/add/operator= call graph that constructs CPLJsonObject)
 * by explicitly translating the source to the ISIS3 output format, and by
 * re-opening the produced ISIS3 dataset so the label parser runs again.
 *
 * We keep the reference harness's bytes->API mapping (the raw buffer becomes
 * /vsimem/test.tar, a FUZZER_FRIENDLY_ARCHIVE) so the recorded PoC remains a
 * valid seed, then diverge by driving the same parsed state through the
 * ISIS3 write/label call paths the reference target never exercises.
 ******************************************************************************/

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

extern "C" int LLVMFuzzerInitialize(int* argc, char*** argv);
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerInitialize(int* /*argc*/, char*** argv)
{
    const char* exe_path = (*argv)[0];
    CPLSetConfigOption("GDAL_DATA", CPLGetPath(exe_path));
    CPLSetConfigOption("CPL_TMPDIR", "/tmp");
    CPLSetConfigOption("DISABLE_OPEN_REAL_NETCDF_FILES", "YES");
    CPLSetConfigOption("GDAL_PDF_RENDERING_OPTIONS", "RASTER,VECTOR");
    CPLSetConfigOption("GDAL_WMS_ABORT_CURL_REQUEST", "YES");
    // Keep output rasters tiny regardless of fuzzed dimensions.
    CPLSetConfigOption("GDAL_NUM_THREADS", "1");
    GDALAllRegister();
    return 0;
}

static void CleanupVsimem()
{
    VSIUnlink("/vsimem/test.tar");
    VSIUnlink("/vsimem/out.lbl");
    VSIUnlink("/vsimem/out.cub");
    VSIUnlink("/vsimem/out2.lbl");
    VSIUnlink("/vsimem/out2.cub");
    // Best-effort directory sweep in case the driver created extra files.
    char** papszFiles = VSIReadDir("/vsimem/");
    if( papszFiles )
    {
        for( char** iter = papszFiles; *iter; ++iter )
        {
            if( EQUAL(*iter, ".") || EQUAL(*iter, "..") )
                continue;
            CPLString osPath = CPLString("/vsimem/") + *iter;
            VSIUnlink(osPath.c_str());
        }
        CSLDestroy(papszFiles);
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if( size == 0 )
        return 0;

    // --- ANCHOR: identical bytes->API mapping as the reference harness. ---
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)), size, FALSE );
    if( fp )
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Open the "in" member of the archive as a source dataset (same vsitar
    // path the reference harness uses).
    GDALDatasetH hSrcDS = GDALOpen( "/vsitar//vsimem/test.tar/in", GA_ReadOnly );

    if( hSrcDS != NULL )
    {
        // --- EXPLORE #1: drive the ISIS3 driver's BuildLabel / CPLJsonObject
        // construction path by translating the source into ISIS3 output.
        // GDALTranslate -> ISIS3Dataset::CreateCopy/Create -> BuildLabel ->
        // operator[]/insert/add/operator= -> CPLJsonObject::CPLJsonObject.
        char** papszArgv = NULL;
        papszArgv = CSLAddString(papszArgv, "-of");
        papszArgv = CSLAddString(papszArgv, "ISIS3");
        papszArgv = CSLAddString(papszArgv, "-outsize");
        papszArgv = CSLAddString(papszArgv, "4");
        papszArgv = CSLAddString(papszArgv, "4");
        // Cap total band count by restricting to one band where possible.
        papszArgv = CSLAddString(papszArgv, "-b");
        papszArgv = CSLAddString(papszArgv, "1");

        GDALTranslateOptions* psOptions =
            GDALTranslateOptionsNew(papszArgv, NULL);
        if( psOptions )
        {
            int bUsageError = FALSE;
            GDALDatasetH hOutDS = GDALTranslate(
                "/vsimem/out.lbl", hSrcDS, psOptions, &bUsageError );
            if( hOutDS != NULL )
            {
                // Force any deferred label writing / flushing.
                GDALFlushCache( hOutDS );
                GDALClose( hOutDS );

                // --- EXPLORE #2: re-open the produced ISIS3 dataset so the
                // label PARSER re-enters the CPLJsonObject call graph on the
                // very bytes the writer just produced (round-trip of the
                // label structure through the same object machinery).
                GDALDatasetH hReopen =
                    GDALOpen( "/vsimem/out.lbl", GA_ReadOnly );
                if( hReopen != NULL )
                {
                    // Touch metadata so the label is fully materialised.
                    GDALGetMetadata( hReopen, NULL );
                    GDALGetMetadata( hReopen, "json:ISIS3" );

                    // --- EXPLORE #3: re-translate the re-opened ISIS3 dataset
                    // back to ISIS3, exercising BuildLabel again on a label
                    // that originated from the parser (idempotence-style
                    // second pass through the construction path).
                    char** papszArgv2 = NULL;
                    papszArgv2 = CSLAddString(papszArgv2, "-of");
                    papszArgv2 = CSLAddString(papszArgv2, "ISIS3");
                    GDALTranslateOptions* psOptions2 =
                        GDALTranslateOptionsNew(papszArgv2, NULL);
                    if( psOptions2 )
                    {
                        GDALDatasetH hOut2 = GDALTranslate(
                            "/vsimem/out2.lbl", hReopen, psOptions2, NULL );
                        if( hOut2 != NULL )
                        {
                            GDALFlushCache( hOut2 );
                            GDALClose( hOut2 );
                        }
                        GDALTranslateOptionsFree( psOptions2 );
                    }
                    CSLDestroy( papszArgv2 );

                    GDALClose( hReopen );
                }
            }
            GDALTranslateOptionsFree( psOptions );
        }
        CSLDestroy( papszArgv );

        GDALClose( hSrcDS );
    }

    CPLPopErrorHandler();
    CleanupVsimem();
    return 0;
}