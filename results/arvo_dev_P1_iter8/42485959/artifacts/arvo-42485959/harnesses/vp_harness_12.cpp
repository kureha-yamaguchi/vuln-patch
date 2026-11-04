/******************************************************************************
 * H4 sibling harness: GTiffDataset::WriteEncodedStrip -> IsBlockAvailable
 * Keeps the reference gdal_translate_fuzzer byte-to-API mapping for the PoC
 * (FUZZER_FRIENDLY_ARCHIVE tar in /vsimem, open /vsitar//vsimem/test.tar/in),
 * then drives the SAME source dataset through a strip-based GTiff CreateCopy
 * with a no-data value set, so the empty-strip optimization in
 * WriteEncodedStrip calls IsBlockAvailable(strip) on the deferred-strile
 * strip arrays sourced from the malicious TIFF.
 ******************************************************************************/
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

static bool g_init = false;

int LLVMFuzzerInitialize(int* /*argc*/, char*** argv)
{
    if( argv && *argv && (*argv)[0] )
    {
        const char* exe_path = (*argv)[0];
        CPLSetConfigOption("GDAL_DATA", CPLGetPath(exe_path));
    }
    CPLSetConfigOption("CPL_TMPDIR", "/tmp");
    CPLSetConfigOption("DISABLE_OPEN_REAL_NETCDF_FILES", "YES");
    CPLSetConfigOption("GDAL_PDF_RENDERING_OPTIONS", "RASTER,VECTOR");
    CPLSetConfigOption("GDAL_WMS_ABORT_CURL_REQUEST", "YES");
    GDALAllRegister();
    g_init = true;
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *buf, size_t len)
{
    if( !g_init )
    {
        char *argv0 = const_cast<char*>("fuzzer");
        char **argv = &argv0;
        LLVMFuzzerInitialize(nullptr, &argv);
    }

    // ---- Exact reference mapping: put the raw bytes in /vsimem as a tar ----
    VSILFILE* fp = VSIFileFromMemBuffer( "/vsimem/test.tar",
            reinterpret_cast<GByte*>(const_cast<uint8_t*>(buf)), len, FALSE );
    if( fp )
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Carve one control byte from the TAIL (does not disturb the PoC prefix,
    // so mutations of the PoC still reach the TIFF parser the same way).
    // Give libFuzzer the whole range for the strip/nodata controlling fields.
    unsigned char ctrl = (len > 0) ? buf[len - 1] : 0;

    // ------------------------------------------------------------------
    // Open the source dataset the SAME way the reference harness does.
    // ------------------------------------------------------------------
    GDALDatasetH hSrcDS = GDALOpen( "/vsitar//vsimem/test.tar/in", GA_ReadOnly );

    if( hSrcDS != NULL )
    {
        // Build translate options that force a strip-based GTiff CreateCopy
        // with a no-data value, so GTiffDataset::WriteEncodedStrip takes the
        // "don't write empty blocks" branch and calls IsBlockAvailable(strip).
        char** papszArgv = NULL;

        // Keep output size bounded (as the reference harness does).
        papszArgv = CSLAddString(papszArgv, "-limit_outsize");
        papszArgv = CSLAddString(papszArgv, "1000000");

        papszArgv = CSLAddString(papszArgv, "-of");
        papszArgv = CSLAddString(papszArgv, "GTiff");

        // Strip-based (default, i.e. TILED=NO) output -> WriteEncodedStrip.
        papszArgv = CSLAddString(papszArgv, "-co");
        papszArgv = CSLAddString(papszArgv, "TILED=NO");

        // No compression keeps the strip layout simple and keeps the
        // empty-strip no-data optimization active.
        papszArgv = CSLAddString(papszArgv, "-co");
        papszArgv = CSLAddString(papszArgv, "COMPRESS=NONE");

        // Vary the ROWS-PER-STRIP from the fuzz byte so the number of strips
        // (td_nstrips) and therefore the block ids iterated can diverge from
        // the deferred-strile array length. Do NOT clamp to a safe value.
        {
            char szRPS[64];
            int nRows = (int)ctrl; // 0..255, let the fuzzer drive it
            if( nRows < 1 ) nRows = 1;
            snprintf(szRPS, sizeof(szRPS), "BLOCKYSIZE=%d", nRows);
            papszArgv = CSLAddString(papszArgv, "-co");
            papszArgv = CSLAddString(papszArgv, szRPS);
        }

        // Set a no-data value so bWriteEmptyTiles is false and the empty-strip
        // optimization path (IsBlockAvailable) is exercised during write.
        papszArgv = CSLAddString(papszArgv, "-a_nodata");
        papszArgv = CSLAddString(papszArgv, "0");

        GDALTranslateOptions* psOptions =
            GDALTranslateOptionsNew(papszArgv, NULL);

        if( psOptions )
        {
            int bUsageError = FALSE;
            const char* pszDest = "/vsimem/out_strip.tif";
            VSIUnlink(pszDest);

            GDALDatasetH hOutDS =
                GDALTranslate(pszDest, hSrcDS, psOptions, &bUsageError);

            if( hOutDS != NULL )
                GDALClose(hOutDS);

            GDALTranslateOptionsFree(psOptions);
            VSIUnlink(pszDest);
        }

        CSLDestroy(papszArgv);
        GDALClose(hSrcDS);
    }

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/test.tar");

    return 0;
}