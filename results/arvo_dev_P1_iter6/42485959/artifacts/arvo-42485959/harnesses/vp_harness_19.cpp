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
        // Make the deferred-strile / write optimizations active and bounded.
        GDALAllRegister();
        bInit = true;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    // Same bytes-to-API mapping as the reference harness: the whole input is a
    // FUZZER_FRIENDLY_ARCHIVE tar whose "/in" member is the crafted TIFF, and
    // whose "cmd.txt" holds gdal_translate args. We keep that anchor so the
    // recorded PoC remains a valid seed.
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/wes.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        static_cast<vsi_l_offset>(size), FALSE );
    if( fp == nullptr )
        return 0;
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Open the crafted TIFF read-only: this is what populates the deferred
    // strile arrays (td_stripoffset_entry / td_stripbytecount_entry) whose
    // sizing is the root cause. We keep the source GA_ReadOnly so the deferred
    // optimization stays live, then feed it into CreateCopy on the WRITE path.
    GDALDatasetH hSrcDS = GDALOpen("/vsitar//vsimem/wes.tar/in", GA_ReadOnly);

    if( hSrcDS != nullptr )
    {
        // Carve a few control bytes from the archive tail to let the fuzzer
        // steer which GTiff write-path branch runs. We deliberately do NOT
        // clamp these to "safe" values: SPARSE_OK/COMPRESS/TILED select the
        // empty-tile-skipping code in WriteEncodedStrip/WriteEncodedTile that
        // calls the single-arg IsBlockAvailable(strip).
        uint8_t ctrl = (size > 0) ? data[size - 1] : 0;
        uint8_t ctrl2 = (size > 1) ? data[size - 2] : 0;

        char** papszCO = nullptr;

        // SPARSE_OK=TRUE is the primary trigger: it sets bWriteEmptyTiles=false,
        // so WriteEncodedStrip consults IsBlockAvailable(strip) to decide
        // whether to skip a nodata strip -- indexing the (possibly undersized)
        // deferred strip arrays on the write path.
        if( ctrl & 0x01 )
            papszCO = CSLSetNameValue(papszCO, "SPARSE_OK", "TRUE");
        else
            papszCO = CSLSetNameValue(papszCO, "SPARSE_OK", "FALSE");

        // Toggle compression: the compressed write path also forces single-pass
        // block writes through WriteEncodedStrip.
        switch( ctrl & 0x06 )
        {
            case 0x02: papszCO = CSLSetNameValue(papszCO, "COMPRESS", "DEFLATE"); break;
            case 0x04: papszCO = CSLSetNameValue(papszCO, "COMPRESS", "LZW"); break;
            case 0x06: papszCO = CSLSetNameValue(papszCO, "COMPRESS", "PACKBITS"); break;
            default: break; // uncompressed, like the PoC source
        }

        // Toggle tiled vs stripped output. Stripped output drives
        // WriteEncodedStrip (our assigned H2 site); tiled drives
        // WriteEncodedTile (a sibling caller of IsBlockAvailable).
        if( ctrl & 0x08 )
        {
            papszCO = CSLSetNameValue(papszCO, "TILED", "YES");
            papszCO = CSLSetNameValue(papszCO, "BLOCKXSIZE", "16");
            papszCO = CSLSetNameValue(papszCO, "BLOCKYSIZE", "16");
        }

        // Keep output small; GDAL also enforces limit_outsize elsewhere but the
        // write path is driven purely by source geometry, not these.
        if( ctrl2 & 0x01 )
            papszCO = CSLSetNameValue(papszCO, "BLOCKYSIZE", "1");

        GDALDriverH hDrv = GDALGetDriverByName("GTiff");
        if( hDrv != nullptr )
        {
            // Direct GDALCreateCopy into a GTiff: this is the write-path route
            // that no accepted harness exercises. It runs
            // GTiffDataset::CreateCopy -> (band write loop) ->
            // WriteEncodedStrip -> IsBlockAvailable(strip), indexing the same
            // deferred strip arrays sized by td_nstrips / tdir_count that the
            // original read-path crash abused -- but along the write branch the
            // CreateCopy fix did not harden.
            const char* pszOut = "/vsimem/wes_out.tif";

            GDALDatasetH hOutDS = GDALCreateCopy(
                hDrv, pszOut, hSrcDS,
                /* bStrict = */ FALSE,
                papszCO,
                /* pfnProgress = */ nullptr,
                /* pProgressData = */ nullptr );

            if( hOutDS != nullptr )
            {
                // FlushCache / close triggers any deferred strip writes.
                GDALClose(hOutDS);
            }

            VSIUnlink(pszOut);
        }

        CSLDestroy(papszCO);

        GDALClose(hSrcDS);
    }

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/wes.tar");

    return 0;
}