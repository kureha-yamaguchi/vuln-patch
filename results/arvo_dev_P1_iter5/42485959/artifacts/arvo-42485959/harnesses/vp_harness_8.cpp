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

static void DoInit()
{
    static bool bInit = false;
    if( bInit )
        return;
    bInit = true;
    CPLSetConfigOption("CPL_TMPDIR", "/tmp");
    CPLSetConfigOption("DISABLE_OPEN_REAL_NETCDF_FILES", "YES");
    CPLSetConfigOption("GDAL_PDF_RENDERING_OPTIONS", "RASTER,VECTOR");
    CPLSetConfigOption("GDAL_WMS_ABORT_CURL_REQUEST", "YES");
    GDALAllRegister();
}

int LLVMFuzzerInitialize(int* /*argc*/, char*** argv)
{
    const char* exe_path = (*argv)[0];
    CPLSetConfigOption("GDAL_DATA", CPLGetPath(exe_path));
    DoInit();
    return 0;
}

// ---------------------------------------------------------------------------
// H2 exploration: once the source dataset is open (same parsed state as the
// PoC), hammer GTiffRasterBand::GetMetadataItem with BLOCK_OFFSET_ /
// BLOCK_SIZE_ keys in the "TIFF" domain. Those keys cause GetMetadataItem to
// call IsBlockAvailable with a block id derived from the i/j indices in the
// key string, trusting the same td_stripoffset/td_stripbytecount array sizing
// assumption that is violated when libtiff truncated the strile arrays.
//
// We feed the i/j indices to IsBlockAvailable across a wide range (small,
// exactly at tdir_count boundaries, and large) so the fuzzer can drive block
// ids into the gap between the (truncated) allocation and tdir_count.
// ---------------------------------------------------------------------------
static void ProbeBlockMetadata(GDALDatasetH hDS)
{
    if( hDS == NULL )
        return;

    const int nBands = GDALGetRasterCount(hDS);
    if( nBands <= 0 )
        return;

    // Try a handful of bands (first few) to exercise planar/separate paths.
    const int nBandsToProbe = (nBands < 4) ? nBands : 4;

    // A spread of block index values: boundary-ish and large. The fuzzer can
    // mutate raster dims / tag counts to make any of these land in the
    // vulnerable gap.
    static const int anIdx[] = {
        0, 1, 2, 3, 7, 15, 16, 31, 63, 64, 127, 255, 256,
        1023, 1024, 4095, 65535, 65536, 1000000, 2000000000
    };
    const int nIdx = (int)(sizeof(anIdx) / sizeof(anIdx[0]));

    for( int iBand = 1; iBand <= nBandsToProbe; ++iBand )
    {
        GDALRasterBandH hBand = GDALGetRasterBand(hDS, iBand);
        if( hBand == NULL )
            continue;

        for( int a = 0; a < nIdx; ++a )
        {
            for( int b = 0; b < nIdx; ++b )
            {
                char szKey[128];

                snprintf(szKey, sizeof(szKey),
                         "BLOCK_OFFSET_%d_%d", anIdx[a], anIdx[b]);
                GDALGetMetadataItem(hBand, szKey, "TIFF");

                snprintf(szKey, sizeof(szKey),
                         "BLOCK_SIZE_%d_%d", anIdx[a], anIdx[b]);
                GDALGetMetadataItem(hBand, szKey, "TIFF");
            }
        }
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    DoInit();

    // ---- Identical byte-to-API mapping as the reference harness. ----
    // The whole input is dropped into /vsimem/test.tar as a
    // FUZZER_FRIENDLY_ARCHIVE; the embedded "in" member is the TIFF.
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)), size, FALSE );
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    char** papszArgv = NULL;

    // Prevent generating too big output raster.
    papszArgv = CSLAddString(papszArgv, "-limit_outsize");
    papszArgv = CSLAddString(papszArgv, "1000000");

    fp = VSIFOpenL("/vsitar//vsimem/test.tar/cmd.txt", "rb");
    if( fp != NULL )
    {
        const char* pszLine = NULL;
        while( (pszLine = CPLReadLineL(fp)) != NULL )
        {
            if( !EQUAL(pszLine, "-limit_outsize") )
                papszArgv = CSLAddString(papszArgv, pszLine);
        }
        VSIFCloseL(fp);
    }

    if( papszArgv != NULL )
    {
        GDALTranslateOptions* psOptions =
            GDALTranslateOptionsNew(papszArgv, NULL);
        if( psOptions )
        {
            GDALDatasetH hSrcDS =
                GDALOpen( "/vsitar//vsimem/test.tar/in", GA_ReadOnly );
            if( hSrcDS != NULL )
            {
                // --- H2 EXPLORATION ---
                // Before the generic translate path, exercise the sibling
                // caller of IsBlockAvailable: GTiffRasterBand::GetMetadataItem
                // with BLOCK_OFFSET_/BLOCK_SIZE_ keys. Same parsed dataset
                // state as the PoC, different public entry point into the
                // unchecked array index.
                ProbeBlockMetadata(hSrcDS);

                // --- ANCHOR: the exact reference path that the recorded PoC
                // was shaped for (GDALTranslate -> CreateCopy ->
                // GDALDatasetCopyWholeRaster -> IGetDataCoverageStatus ->
                // IsBlockAvailable). ---
                GDALDatasetH hOutDS = GDALTranslate(
                    "/vsimem/out", hSrcDS, psOptions, NULL );
                if( hOutDS != NULL )
                    GDALClose(hOutDS);

                GDALClose(hSrcDS);
            }
            GDALTranslateOptionsFree(psOptions);
        }
        CSLDestroy(papszArgv);
    }

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/out");
    VSIUnlink("/vsimem/test.tar");

    return 0;
}