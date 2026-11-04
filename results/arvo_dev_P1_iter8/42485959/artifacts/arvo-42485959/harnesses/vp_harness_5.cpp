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

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // --- Keep the reference harness byte-to-API mapping EXACTLY ---
    // The whole buffer is a FUZZER_FRIENDLY_ARCHIVE tar; the member "in" is the
    // source TIFF, and cmd.txt (if present) carries extra translate options.
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)), size, FALSE);
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    char** papszArgv = NULL;

    // Prevent generating too big output raster (same as reference), set first.
    papszArgv = CSLAddString(papszArgv, "-limit_outsize");
    papszArgv = CSLAddString(papszArgv, "1000000");

    // --- EXPLORATION (H3): force a tiled GTiff output so the CreateCopy write
    // path consults GTiffDataset::WriteEncodedTile -> IsBlockAvailable for
    // tiles indexed beyond the deferred-strile fill length. We force GTiff as
    // the output format and TILED=YES with fuzzer-owned tile dimensions, so
    // we start inside the right dialect regardless of what cmd.txt asks.
    papszArgv = CSLAddString(papszArgv, "-of");
    papszArgv = CSLAddString(papszArgv, "GTiff");
    papszArgv = CSLAddString(papszArgv, "-co");
    papszArgv = CSLAddString(papszArgv, "TILED=YES");

    // Carve tile dimensions from the FIRST bytes of the fuzz input so
    // libFuzzer owns them; give it the whole (constrained-to-valid-16-mult)
    // range. TIFF requires tile dims to be multiples of 16.
    {
        unsigned int bx = 16, by = 16;
        if (size >= 4)
        {
            unsigned int rx = ((unsigned int)data[0] | ((unsigned int)data[1] << 8));
            unsigned int ry = ((unsigned int)data[2] | ((unsigned int)data[3] << 8));
            // map into [16, 8192] in multiples of 16
            bx = 16 + ((rx % 512) * 16);
            by = 16 + ((ry % 512) * 16);
        }
        char szBX[64];
        char szBY[64];
        snprintf(szBX, sizeof(szBX), "BLOCKXSIZE=%u", bx);
        snprintf(szBY, sizeof(szBY), "BLOCKYSIZE=%u", by);
        papszArgv = CSLAddString(papszArgv, "-co");
        papszArgv = CSLAddString(papszArgv, szBX);
        papszArgv = CSLAddString(papszArgv, "-co");
        papszArgv = CSLAddString(papszArgv, szBY);
    }

    // Still honour any cmd.txt options supplied by the archive, exactly like
    // the reference harness (skipping -limit_outsize). This preserves the
    // PoC's byte->API mapping while layering the tiled-output route on top.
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
                // Primary route: translate (CreateCopy) into a TILED GTiff in
                // /vsimem. On the vulnerable build this drives
                // GTiffDataset::CreateCopy -> GDALDatasetCopyWholeRaster /
                // WriteEncodedTile -> IsBlockAvailable with a tile block id
                // that can exceed the deferred-strile array length.
                int bUsageError = FALSE;
                GDALDatasetH hOutDS = NULL;
                try
                {
                    hOutDS = GDALTranslate("/vsimem/out_tiled.tif",
                                           hSrcDS, psOptions, &bUsageError);
                }
                catch (...)
                {
                    hOutDS = NULL;
                }

                if (hOutDS != NULL)
                {
                    try { GDALClose(hOutDS); } catch (...) {}
                    VSIUnlink("/vsimem/out_tiled.tif");
                }

                try { GDALClose(hSrcDS); } catch (...) {}
            }
            GDALTranslateOptionsFree(psOptions);
        }
        CSLDestroy(papszArgv);
    }

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/test.tar");

    return 0;
}