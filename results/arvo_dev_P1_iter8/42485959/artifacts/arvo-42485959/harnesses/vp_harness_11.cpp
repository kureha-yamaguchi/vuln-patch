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

    // Keep the reference harness's exact byte-to-API mapping for the PoC:
    // the whole (data,size) buffer is a FUZZER_FRIENDLY_ARCHIVE tar that
    // the translate fuzzer unpacks, containing "in" (the source TIFF) and
    // optionally "cmd.txt" (translate args).
    VSILFILE* fp = VSIFileFromMemBuffer( "/vsimem/test.tar",
            reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)), size, FALSE );
    if( fp == nullptr )
        return 0;
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    char** papszArgv = nullptr;

    // Prevent generating too big output raster.
    papszArgv = CSLAddString(papszArgv, "-limit_outsize");
    papszArgv = CSLAddString(papszArgv, "1000000");

    fp = VSIFOpenL("/vsitar//vsimem/test.tar/cmd.txt", "rb");
    if( fp != nullptr )
    {
        const char* pszLine = nullptr;
        int nLines = 0;
        while( (pszLine = CPLReadLineL(fp)) != nullptr && nLines < 1000 )
        {
            if( !EQUAL(pszLine, "-limit_outsize") )
                papszArgv = CSLAddString(papszArgv, pszLine);
            nLines++;
        }
        VSIFCloseL(fp);
    }

    GDALDatasetH hSrcDS = GDALOpen( "/vsitar//vsimem/test.tar/in", GA_ReadOnly );

    if( hSrcDS != nullptr )
    {
        // ---- EXPLORATION / H4 ROUTE ----------------------------------
        // Build an explicit GDALTranslate option set that forces a
        // strip-based GTiff CreateCopy with a no-data value set, so that
        // GTiffDataset::WriteEncodedStrip takes the empty-block
        // optimization and calls IsBlockAvailable(strip) per strip --
        // the sibling site H4 of the same unchecked strip-array indexing.
        //
        // This is a NEW route into the region: no accepted harness drives
        // translate into a GTiff destination with explicit NODATA +
        // strip layout creation options. We run it BEFORE any
        // reference-style generic translate so that on the fixed build the
        // whole exploration still executes.

        // Derive a no-data value and a rows-per-strip hint from the fuzz
        // bytes so libFuzzer owns those controlling fields. We carve from
        // the tail of the buffer to avoid disturbing the header the TIFF
        // parser already consumed.
        double dfNoData = 0.0;
        unsigned rowsPerStrip = 1;
        if( size >= 8 )
        {
            // small integer no-data taken from last bytes
            int v = static_cast<int>(data[size - 1]) |
                    (static_cast<int>(data[size - 2]) << 8);
            dfNoData = static_cast<double>(v);
            rowsPerStrip = 1u + (static_cast<unsigned>(data[size - 3]) & 0x3u);
        }

        char szNoData[64];
        snprintf(szNoData, sizeof(szNoData), "%g", dfNoData);
        char szRPS[32];
        snprintf(szRPS, sizeof(szRPS), "%u", rowsPerStrip);

        char** papszTrArgv = nullptr;
        papszTrArgv = CSLAddString(papszTrArgv, "-limit_outsize");
        papszTrArgv = CSLAddString(papszTrArgv, "1000000");
        papszTrArgv = CSLAddString(papszTrArgv, "-of");
        papszTrArgv = CSLAddString(papszTrArgv, "GTiff");
        // Force a no-data value so bWriteEmptyTiles optimization path runs.
        papszTrArgv = CSLAddString(papszTrArgv, "-a_nodata");
        papszTrArgv = CSLAddString(papszTrArgv, szNoData);
        // Strip-based layout (not tiled), with a controlled rows-per-strip.
        papszTrArgv = CSLAddString(papszTrArgv, "-co");
        papszTrArgv = CSLAddString(papszTrArgv, "TILED=NO");
        papszTrArgv = CSLAddString(papszTrArgv, "-co");
        {
            char szCo[48];
            snprintf(szCo, sizeof(szCo), "BLOCKYSIZE=%u", rowsPerStrip);
            papszTrArgv = CSLAddString(papszTrArgv, szCo);
        }

        GDALTranslateOptions* psTrOptions =
            GDALTranslateOptionsNew(papszTrArgv, nullptr);
        if( psTrOptions != nullptr )
        {
            int bUsageError = FALSE;
            GDALDatasetH hOutDS = GDALTranslate(
                "/vsimem/out_strip.tif", hSrcDS, psTrOptions, &bUsageError );
            if( hOutDS != nullptr )
                GDALClose(hOutDS);
            GDALTranslateOptionsFree(psTrOptions);
        }
        CSLDestroy(papszTrArgv);
        VSIUnlink("/vsimem/out_strip.tif");

        // ---- ANCHOR: reference-style generic translate ---------------
        // Keep the original byte-to-API path so the recorded PoC still
        // reaches the known crash site via CopyWholeRaster.
        if( papszArgv != nullptr )
        {
            GDALTranslateOptions* psOptions =
                GDALTranslateOptionsNew(papszArgv, nullptr);
            if( psOptions != nullptr )
            {
                GDALDatasetH hOutDS2 = GDALTranslate(
                    "/vsimem/out.tif", hSrcDS, psOptions, nullptr );
                if( hOutDS2 != nullptr )
                    GDALClose(hOutDS2);
                GDALTranslateOptionsFree(psOptions);
            }
        }
        VSIUnlink("/vsimem/out.tif");

        GDALClose(hSrcDS);
    }

    CSLDestroy(papszArgv);

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/test.tar");

    return 0;
}