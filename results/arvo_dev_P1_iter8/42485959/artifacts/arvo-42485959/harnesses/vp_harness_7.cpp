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
    GDALAllRegister();
    return 0;
}

static void DoInit()
{
    static bool bInit = false;
    if( !bInit )
    {
        GDALAllRegister();
        bInit = true;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    DoInit();

    // Keep the reference harness's byte-to-API mapping EXACTLY: the input is a
    // FUZZER_FRIENDLY_ARCHIVE tar whose "in" member is the source TIFF.
    VSILFILE* fp = VSIFileFromMemBuffer( "/vsimem/test.tar",
            reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)), size, FALSE );
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hSrcDS = GDALOpen( "/vsitar//vsimem/test.tar/in", GA_ReadOnly );

    if( hSrcDS != NULL )
    {
        // ---- EXPLORATION (H4): drive the SAME source band state into a
        // strip-based GTiff CreateCopy with a NODATA value set, so that the
        // empty-block optimization in GTiffDataset::WriteEncodedStrip calls
        // IsBlockAvailable(strip) with a strip id derived from the source
        // raster dimensions / rows-per-strip -- a different write path into
        // the same unchecked strip-array indexing than the PoC's read path.
        //
        // Carve the controlling fields explicitly from the fuzz bytes and give
        // the fuzzer the whole range: the NODATA value and the BLOCKYSIZE
        // (rows-per-strip) determine the strip count and thus the block ids
        // passed to IsBlockAvailable. Do NOT clamp them to "safe" values.

        // Default nodata / rows-per-strip, overridden from the fuzz bytes.
        double dfNoData = 0.0;
        unsigned rowsPerStrip = 1;

        if( size >= 8 )
        {
            // Pull a nodata value and a rows-per-strip count from the tail of
            // the input so the archive header bytes stay intact as the PoC.
            uint32_t v0 = 0, v1 = 0;
            memcpy(&v0, data + size - 8, 4);
            memcpy(&v1, data + size - 4, 4);
            // Map v0 into a bounded-but-arbitrary nodata value.
            dfNoData = static_cast<double>(static_cast<int32_t>(v0));
            // rows-per-strip: 1..65535 so strip count tracks image height.
            rowsPerStrip = (v1 & 0xFFFF);
            if( rowsPerStrip == 0 )
                rowsPerStrip = 1;
        }

        char szNoData[64];
        snprintf(szNoData, sizeof(szNoData), "%.17g", dfNoData);
        char szBYS[32];
        snprintf(szBYS, sizeof(szBYS), "%u", rowsPerStrip);

        char** papszArgv = NULL;
        // Guard against runaway output size.
        papszArgv = CSLAddString(papszArgv, "-limit_outsize");
        papszArgv = CSLAddString(papszArgv, "1000000");
        // Force GeoTIFF output explicitly.
        papszArgv = CSLAddString(papszArgv, "-of");
        papszArgv = CSLAddString(papszArgv, "GTiff");
        // Set a nodata value so bWriteEmptyTiles path triggers
        // IsBlockAvailable(strip) during WriteEncodedStrip.
        papszArgv = CSLAddString(papszArgv, "-a_nodata");
        papszArgv = CSLAddString(papszArgv, szNoData);
        // Strip-based output (NOT tiled) with a fuzzer-chosen rows-per-strip.
        papszArgv = CSLAddString(papszArgv, "-co");
        papszArgv = CSLAddString(papszArgv, "TILED=NO");
        char szBYSOpt[48];
        snprintf(szBYSOpt, sizeof(szBYSOpt), "BLOCKYSIZE=%s", szBYS);
        papszArgv = CSLAddString(papszArgv, "-co");
        papszArgv = CSLAddString(papszArgv, szBYSOpt);
        // Ask for sparse output so the empty-block optimization is exercised.
        papszArgv = CSLAddString(papszArgv, "-co");
        papszArgv = CSLAddString(papszArgv, "SPARSE_OK=TRUE");

        GDALTranslateOptions* psOptions =
            GDALTranslateOptionsNew(papszArgv, NULL);
        if( psOptions )
        {
            int bUsageError = FALSE;
            // CreateCopy into a GTiff memfile: this walks
            // GDALTranslate -> GDALCreateCopy -> GTiffDataset::CreateCopy ->
            // GDALDatasetCopyWholeRaster (read path, PoC's own site) and also
            // GTiffDataset::WriteEncodedStrip (write path, H4) which queries
            // IsBlockAvailable(strip) on the malicious source strip arrays.
            GDALDatasetH hOutDS = GDALTranslate(
                "/vsimem/out_h4.tif", hSrcDS, psOptions, &bUsageError );
            if( hOutDS != NULL )
                GDALClose(hOutDS);
            GDALTranslateOptionsFree(psOptions);
        }
        CSLDestroy(papszArgv);

        GDALClose(hSrcDS);
    }

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/out_h4.tif");
    VSIUnlink("/vsimem/test.tar");

    return 0;
}