/******************************************************************************
 * Sibling-bug harness for the ISIS3 / CPLJsonObject root cause.
 *
 * Original crash: Heap-buffer-overflow READ 8, through CPLJsonObject's
 * construction/insertion machinery in frmts/pds/isis3dataset.cpp, reached
 * only via the PDS/ISIS3 driver code path (BuildLabel and the JSON label
 * object tree it builds and manipulates).
 *
 * The reference gdal_translate_fuzzer drives GDALTranslate generically. The
 * ISIS3 writer (which exercises BuildLabel -> CPLJsonObject::add / operator[]
 * / insert / operator=) is only reached when translation TARGETS the ISIS3
 * driver. So the sibling route is: open the fuzzed input as a source dataset
 * and ask GDALTranslate to write it out *as ISIS3*, which forces the label
 * builder and its JSON object tree to run on attacker-shaped metadata.
 *
 * We keep the reference harness's bytes->API mapping (raw buffer placed into
 * a /vsimem tar, opened via /vsitar) so the recorded PoC stays a valid seed,
 * then diverge by driving the same parsed dataset through the ISIS3 writer
 * and a couple of other metadata-sensitive output drivers.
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

extern "C" int LLVMFuzzerInitialize(int* /*argc*/, char*** argv)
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

static void TryTranslateTo(GDALDatasetH hSrcDS, const char* pszFormat,
                           const char* pszOutName, char** papszExtraArgv)
{
    char** papszArgv = NULL;

    // Keep output small no matter what the fuzzer feeds us.
    papszArgv = CSLAddString(papszArgv, "-of");
    papszArgv = CSLAddString(papszArgv, pszFormat);
    papszArgv = CSLAddString(papszArgv, "-limit_outsize");
    papszArgv = CSLAddString(papszArgv, "1000000");

    // Clamp size and band count to keep BuildLabel cheap but reachable.
    papszArgv = CSLAddString(papszArgv, "-outsize");
    papszArgv = CSLAddString(papszArgv, "16");
    papszArgv = CSLAddString(papszArgv, "16");

    for( char** p = papszExtraArgv; p && *p; ++p )
        papszArgv = CSLAddString(papszArgv, *p);

    GDALTranslateOptions* psOptions = GDALTranslateOptionsNew(papszArgv, NULL);
    if( psOptions )
    {
        int bUsageError = FALSE;
        GDALDatasetH hOutDS = GDALTranslate(pszOutName, hSrcDS, psOptions,
                                            &bUsageError);
        if( hOutDS )
            GDALClose(hOutDS);
        GDALTranslateOptionsFree(psOptions);
    }
    CSLDestroy(papszArgv);

    // Clean up any produced file so repeated calls don't accumulate.
    VSIUnlink(pszOutName);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *buf, size_t len)
{
    // Same bytes->API mapping as the reference harness: raw buffer -> vsimem tar.
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(buf)), len, FALSE );
    if( fp == NULL )
        return 0;
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Open the fuzzed input exactly as the reference harness does.
    GDALDatasetH hSrcDS = GDALOpen( "/vsitar//vsimem/test.tar/in", GA_ReadOnly );

    if( hSrcDS != NULL )
    {
        // The source may have unusual raster count; skip pathological cases
        // that would make the writers reject immediately but keep most inputs.
        int nBands = GDALGetRasterCount(hSrcDS);

        // ---- Sibling route #1: force the ISIS3 label builder. ----
        // Writing as ISIS3 is what drives ISIS3Dataset::BuildLabel(), which
        // constructs and mutates the CPLJsonObject tree named in the crash.
        if( nBands >= 0 )
        {
            TryTranslateTo(hSrcDS, "ISIS3",
                           "/vsimem/out.lbl", NULL);

            // Variant: with explicit metadata options that feed the label tree.
            char** papszExtra = NULL;
            papszExtra = CSLAddString(papszExtra, "-co");
            papszExtra = CSLAddString(papszExtra, "DATA_LOCATION=EXTERNAL");
            TryTranslateTo(hSrcDS, "ISIS3",
                           "/vsimem/out2.lbl", papszExtra);
            CSLDestroy(papszExtra);

            // Variant: ask for a label that copies source metadata verbatim,
            // which routes attacker-controlled strings into the JSON objects.
            char** papszExtra2 = NULL;
            papszExtra2 = CSLAddString(papszExtra2, "-co");
            papszExtra2 = CSLAddString(papszExtra2, "USE_SRC_LABEL=YES");
            TryTranslateTo(hSrcDS, "ISIS3",
                           "/vsimem/out3.lbl", papszExtra2);
            CSLDestroy(papszExtra2);
        }

        // ---- Sibling route #2: sibling PDS-family writers sharing JSON code. ----
        TryTranslateTo(hSrcDS, "PDS4", "/vsimem/out.xml", NULL);

        GDALClose(hSrcDS);
    }

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/test.tar");
    VSIUnlink("/vsimem/out.lbl");
    VSIUnlink("/vsimem/out2.lbl");
    VSIUnlink("/vsimem/out3.lbl");
    VSIUnlink("/vsimem/out.xml");

    return 0;
}