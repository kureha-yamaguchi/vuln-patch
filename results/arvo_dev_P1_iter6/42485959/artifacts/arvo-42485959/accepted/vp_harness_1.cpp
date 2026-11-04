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

// H2: GTiffDataset::WriteEncodedStrip
//
// Root cause: IsBlockAvailable() trusts that td_stripoffset/td_stripbytecount
// arrays are large enough to be indexed by nBlockId, derived from the deferred
// strile optimization (td_stripoffset_entry/td_stripbytecount_entry present).
// A crafted TIFF where tdir_count / td_nstrips / realloc sizing disagree with
// the actual allocation lets IsBlockAvailable read past the heap buffer.
//
// The PoC drove the READ/COPY path (CreateCopy -> CopyWholeRaster ->
// IGetDataCoverageStatus -> IsBlockAvailable). This harness drives the
// WRITE/UPDATE path: GDALTranslate into a GTiff destination with compression
// and SPARSE_OK, so GTiffDataset::WriteEncodedStrip -> IsBlockAvailable(strip)
// runs while re-writing / skipping empty tiles. Same undersized-array
// assumption, different call site.

static void EnsureInit()
{
    static bool bDone = false;
    if( !bDone )
    {
        CPLSetConfigOption("CPL_TMPDIR", "/tmp");
        CPLSetConfigOption("GDAL_WMS_ABORT_CURL_REQUEST", "YES");
        // Allow the deferred-strile path to be exercised; keep reads bounded.
        GDALAllRegister();
        bDone = true;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    if( size < 16 )
        return 0;

    // The reference harness feeds (data, size) verbatim as a
    // FUZZER_FRIENDLY_ARCHIVE containing a "in" member that is the TIFF. Keep
    // that same bytes-to-API mapping so the recorded PoC remains a valid seed:
    // the PoC's first bytes are exactly the FUZZER_FRIENDLY_ARCHIVE magic.
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/wes_test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        static_cast<vsi_l_offset>(size), FALSE );
    if( fp == NULL )
        return 0;
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hSrcDS =
        GDALOpen( "/vsitar//vsimem/wes_test.tar/in", GA_ReadOnly );

    if( hSrcDS != NULL )
    {
        // Carve a couple of controlling bits from the fuzz input so the
        // fuzzer can vary which write-path dialect we drive, without clamping
        // the source TIFF's own strip-count/dimension fields (those live in
        // the TIFF payload the fuzzer already mutates).
        const uint8_t sel = data[0] ^ data[size - 1];

        // Build translate argv that targets a GTiff destination forcing a
        // strip re-write (compression + sparse), so the write path runs and
        // GTiffDataset::WriteEncodedStrip -> IsBlockAvailable(strip) executes.
        char** papszArgv = NULL;
        papszArgv = CSLAddString(papszArgv, "-limit_outsize");
        papszArgv = CSLAddString(papszArgv, "1000000");
        papszArgv = CSLAddString(papszArgv, "-of");
        papszArgv = CSLAddString(papszArgv, "GTiff");

        // Vary compression / tiling / sparsity by fuzz selector; each of these
        // keeps the deferred-strile read + write-path index alive.
        papszArgv = CSLAddString(papszArgv, "-co");
        switch( sel & 0x03 )
        {
            case 0:  papszArgv = CSLAddString(papszArgv, "COMPRESS=DEFLATE"); break;
            case 1:  papszArgv = CSLAddString(papszArgv, "COMPRESS=LZW");     break;
            case 2:  papszArgv = CSLAddString(papszArgv, "COMPRESS=PACKBITS");break;
            default: papszArgv = CSLAddString(papszArgv, "COMPRESS=NONE");    break;
        }

        papszArgv = CSLAddString(papszArgv, "-co");
        papszArgv = CSLAddString(papszArgv, "SPARSE_OK=TRUE");

        if( sel & 0x04 )
        {
            papszArgv = CSLAddString(papszArgv, "-co");
            papszArgv = CSLAddString(papszArgv, "TILED=YES");
        }

        if( sel & 0x08 )
        {
            papszArgv = CSLAddString(papszArgv, "-co");
            papszArgv = CSLAddString(papszArgv, "BLOCKYSIZE=1");
        }

        GDALTranslateOptions* psOptions =
            GDALTranslateOptionsNew(papszArgv, NULL);
        if( psOptions != NULL )
        {
            int bUsageError = FALSE;
            GDALDatasetH hOutDS = GDALTranslate(
                "/vsimem/wes_out.tif", hSrcDS, psOptions, &bUsageError );
            if( hOutDS != NULL )
                GDALClose( hOutDS );
            GDALTranslateOptionsFree(psOptions);
        }

        CSLDestroy(papszArgv);
        GDALClose( hSrcDS );
    }

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/wes_out.tif");
    VSIUnlink("/vsimem/wes_test.tar");

    return 0;
}