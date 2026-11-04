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
    static bool bInit = false;
    if( !bInit )
    {
        CPLSetConfigOption("CPL_TMPDIR", "/tmp");
        CPLSetConfigOption("GDAL_WMS_ABORT_CURL_REQUEST", "YES");
        // Keep the libtiff deferred strile load active (the dialect the PoC exercises).
        GDALAllRegister();
        bInit = true;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    // Anchor: same byte->API mapping as the reference harness. The fuzz bytes
    // are the FUZZER_FRIENDLY_ARCHIVE tar; member "in" is the source TIFF with
    // oversized Strip tag counts. We let the fuzzer own all the TIFF tag fields
    // and dimensions by passing (data,size) through verbatim.
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/wet_src.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)), size, FALSE);
    if( fp == nullptr )
        return 0;
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Open the source dataset the same way the reference target does, so the
    // recorded PoC lands in GA_ReadOnly / deferred-strile state.
    GDALDatasetH hSrcDS = GDALOpen("/vsitar//vsimem/wet_src.tar/in", GA_ReadOnly);

    if( hSrcDS != nullptr )
    {
        // Guard against absurd output sizes so the harness stays fast and does
        // not OOM on its own; but DO NOT clamp the strip tag counts (those are
        // the controlling fields and belong to the fuzzer, carried in the TIFF
        // itself, untouched here).
        int nXSize = GDALGetRasterXSize(hSrcDS);
        int nYSize = GDALGetRasterYSize(hSrcDS);
        int nBands = GDALGetRasterCount(hSrcDS);

        bool bSizeOk = (nBands > 0) &&
                       nXSize > 0 && nYSize > 0 &&
                       (static_cast<int64_t>(nXSize) * nYSize * nBands) < 4000000;

        if( bSizeOk )
        {
            GDALDriverH hGTiff = GDALGetDriverByName("GTiff");
            if( hGTiff != nullptr )
            {
                // ROUTE H5: drive the compressed/tiled WRITE path. CreateCopy
                // with COMPRESS=DEFLATE + TILED=YES makes GTiffDataset use the
                // encode-tile write path (WriteEncodedTile), which calls
                // IsBlockAvailable on the SOURCE-derived strile arrays through a
                // different caller than the CreateCopy coverage scan. This is a
                // public entry point (GDALCreateCopy with creation options) that
                // no accepted harness exercises with these options.
                char** papszCO = nullptr;
                papszCO = CSLSetNameValue(papszCO, "COMPRESS", "DEFLATE");
                papszCO = CSLSetNameValue(papszCO, "TILED", "YES");

                // Pick small, legal block dims so the tiled path is engaged but
                // the number of blocks stays bounded. These do not clamp the
                // attacker-controlled source tdir_count values.
                papszCO = CSLSetNameValue(papszCO, "BLOCKXSIZE", "16");
                papszCO = CSLSetNameValue(papszCO, "BLOCKYSIZE", "16");

                GDALDatasetH hDstDS = GDALCreateCopy(
                    hGTiff, "/vsimem/wet_dst.tif", hSrcDS,
                    FALSE /*bStrict*/, papszCO,
                    nullptr /*pfnProgress*/, nullptr /*pProgressData*/);

                if( hDstDS != nullptr )
                    GDALClose(hDstDS);

                CSLDestroy(papszCO);
                VSIUnlink("/vsimem/wet_dst.tif");

                // Second route variant: non-tiled DEFLATE strip write path, so
                // WriteEncodedStrip-side logic also consults IsBlockAvailable.
                char** papszCO2 = nullptr;
                papszCO2 = CSLSetNameValue(papszCO2, "COMPRESS", "DEFLATE");
                papszCO2 = CSLSetNameValue(papszCO2, "BLOCKYSIZE", "1");

                GDALDatasetH hDstDS2 = GDALCreateCopy(
                    hGTiff, "/vsimem/wet_dst2.tif", hSrcDS,
                    FALSE, papszCO2, nullptr, nullptr);

                if( hDstDS2 != nullptr )
                    GDALClose(hDstDS2);

                CSLDestroy(papszCO2);
                VSIUnlink("/vsimem/wet_dst2.tif");
            }
        }

        GDALClose(hSrcDS);
    }

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/wet_src.tar");

    return 0;
}