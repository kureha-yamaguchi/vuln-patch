/******************************************************************************
 * GDAL translate fuzzer — H4 variant: drive CreateCopy into a strip-based
 * GTiff with a NODATA value set so the empty-block optimization path reaches
 * GTiffDataset::WriteEncodedStrip -> IsBlockAvailable(strip), hitting the same
 * unchecked deferred-strile strip-array indexing as the recorded PoC but
 * through a different write path.
 ****************************************************************************/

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

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // Keep the reference harness byte-to-API mapping EXACTLY: the whole input
    // is a FUZZER_FRIENDLY_ARCHIVE tar placed at /vsimem/test.tar, and the
    // source raster is opened from /vsitar//vsimem/test.tar/in. The recorded
    // PoC is that tar; it must flow to GDALTranslate/CreateCopy unchanged.

    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)), size, FALSE);
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    char** papszArgv = NULL;

    // Prevent oversized output rasters (as the reference harness does).
    papszArgv = CSLAddString(papszArgv, "-limit_outsize");
    papszArgv = CSLAddString(papszArgv, "1000000");

    // H4 steering: force a STRIP-based GTiff destination (default is stripped,
    // so do NOT set TILED), and set a NODATA value so the empty-block
    // optimization in WriteEncodedStrip runs IsBlockAvailable(strip).
    // Also request GTiff explicitly as output format so CreateCopy goes to
    // GTiffDataset::CreateCopy -> GDALDatasetCopyWholeRaster.
    papszArgv = CSLAddString(papszArgv, "-of");
    papszArgv = CSLAddString(papszArgv, "GTiff");

    // Carve a nodata value from the first bytes of the payload so the fuzzer
    // owns it (the empty-tile optimization keys off it). Do not clamp.
    {
        double dfNoData = 0.0;
        if (size >= sizeof(double))
            memcpy(&dfNoData, data, sizeof(double));
        char szNoData[64];
        snprintf(szNoData, sizeof(szNoData), "%.17g", dfNoData);
        papszArgv = CSLAddString(papszArgv, "-a_nodata");
        papszArgv = CSLAddString(papszArgv, szNoData);
    }

    // Allow cmd.txt inside the archive to further tune options (same as the
    // reference harness), but keep -limit_outsize enforced.
    fp = VSIFOpenL("/vsitar//vsimem/test.tar/cmd.txt", "rb");
    if (fp != NULL)
    {
        const char* pszLine = NULL;
        while ((pszLine = CPLReadLineL(fp)) != NULL)
        {
            if (!EQUAL(pszLine, "-limit_outsize"))
                papszArgv = CSLAddString(papszArgv, pszLine);
        }
        VSIFCloseL(fp);
    }

    if (papszArgv != NULL)
    {
        GDALTranslateOptions* psOptions =
            GDALTranslateOptionsNew(papszArgv, NULL);
        if (psOptions)
        {
            GDALDatasetH hSrcDS =
                GDALOpen("/vsitar//vsimem/test.tar/in", GA_ReadOnly);
            if (hSrcDS != NULL)
            {
                int bUsageError = FALSE;
                // The anchor: translate into a strip-based GTiff, which runs
                // CreateCopy -> GDALDatasetCopyWholeRaster ->
                // IGetDataCoverageStatus/WriteEncodedStrip -> IsBlockAvailable.
                GDALDatasetH hOutDS = GDALTranslate(
                    "/vsimem/out.tif", hSrcDS, psOptions, &bUsageError);
                if (hOutDS != NULL)
                    GDALClose(hOutDS);

                GDALClose(hSrcDS);
            }
            GDALTranslateOptionsFree(psOptions);
        }
        CSLDestroy(papszArgv);
    }

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/out.tif");
    VSIUnlink("/vsimem/test.tar");

    return 0;
}