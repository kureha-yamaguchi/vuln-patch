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
        // Keep execution inside the GTiff region; do not let the fuzzer wander
        // into unrelated drivers that triggered the unrelated OOM.
        GDALRegister_GTiff();
        inited = true;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    if( size < 8 )
        return 0;

    // Keep the exact byte-to-API mapping of the reference harness:
    // the raw (data,size) becomes the /vsitar/ archive, and the source
    // dataset is "/vsitar//vsimem/test.tar/in".
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        size, FALSE );
    if( fp == nullptr )
        return 0;
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hSrcDS = GDALOpen( "/vsitar//vsimem/test.tar/in", GA_ReadOnly );
    if( hSrcDS == nullptr )
    {
        CPLPopErrorHandler();
        VSIUnlink("/vsimem/test.tar");
        return 0;
    }

    // ---------------------------------------------------------------
    // H4 route: CreateCopy into a STRIP-based GTiff (the default, no
    // TILED), with NODATA set so the empty-block optimization in
    // GTiffDataset::WriteEncodedStrip queries IsBlockAvailable(strip)
    // per strip, indexing the deferred-strile strip arrays that the
    // malicious source dataset state can leave shorter than the tag
    // count.  We drive the write path directly via GDALCreateCopy on
    // the GTiff driver, which is a public entry point not exercised by
    // the accepted harnesses (they use GDALTranslate instead).
    // ---------------------------------------------------------------

    // Carve the controlling fields from the fuzz bytes. Give libFuzzer
    // the full range of these values; do not clamp to "safe" ranges.
    const double dfNoData =
        static_cast<double>(static_cast<int16_t>(
            (static_cast<uint16_t>(data[0]) << 8) | data[1]));

    // Small rows-per-strip values maximise the number of strips, so the
    // per-strip IsBlockAvailable loop walks far into the strip arrays.
    unsigned rps = (static_cast<unsigned>(data[2]) << 8) | data[3];
    if( rps == 0 )
        rps = 1;

    char szNoData[64];
    snprintf(szNoData, sizeof(szNoData), "%f", dfNoData);
    char szRps[32];
    snprintf(szRps, sizeof(szRps), "%u", rps);

    GDALDriverH hGTiff = GDALGetDriverByName("GTiff");
    if( hGTiff != nullptr )
    {
        char** papszCO = nullptr;
        // Strip-based output (do NOT set TILED): forces the strip write
        // path -> WriteEncodedStrip -> IsBlockAvailable(strip).
        papszCO = CSLSetNameValue(papszCO, "BLOCKYSIZE", szRps);
        // NODATA set so bWriteEmptyTiles is false and the empty-block
        // optimisation calls IsBlockAvailable per strip.
        papszCO = CSLSetNameValue(papszCO, "NODATA", szNoData);
        papszCO = CSLSetNameValue(papszCO, "PROFILE", "GDALGeoTIFF");

        GDALDatasetH hOutA = GDALCreateCopy(
            hGTiff, "/vsimem/out_strip.tif", hSrcDS,
            FALSE, papszCO, nullptr, nullptr );
        if( hOutA != nullptr )
            GDALClose(hOutA);

        CSLDestroy(papszCO);
        VSIUnlink("/vsimem/out_strip.tif");

        // Second variant: a tiny forced block height to inflate strip
        // count while also compressing, exercising a different cc/empty
        // block computation feeding the same IsBlockAvailable indexing.
        char** papszCO2 = nullptr;
        papszCO2 = CSLSetNameValue(papszCO2, "BLOCKYSIZE", "1");
        papszCO2 = CSLSetNameValue(papszCO2, "NODATA", szNoData);
        GDALDatasetH hOutB = GDALCreateCopy(
            hGTiff, "/vsimem/out_strip2.tif", hSrcDS,
            FALSE, papszCO2, nullptr, nullptr );
        if( hOutB != nullptr )
            GDALClose(hOutB);
        CSLDestroy(papszCO2);
        VSIUnlink("/vsimem/out_strip2.tif");
    }

    GDALClose(hSrcDS);
    CPLPopErrorHandler();
    VSIUnlink("/vsimem/test.tar");

    return 0;
}