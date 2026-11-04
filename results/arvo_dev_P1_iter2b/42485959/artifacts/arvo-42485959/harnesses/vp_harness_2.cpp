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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // Anchor: same bytes-to-API mapping as the reference harness.
    // The PoC is a FUZZER_FRIENDLY_ARCHIVE tar containing an "in" member
    // (and optionally a "cmd.txt"). We mount it in /vsimem and open the
    // "in" member as a source dataset.
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)), size, FALSE);
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    char** papszArgv = NULL;
    // Keep output bounded.
    papszArgv = CSLAddString(papszArgv, "-limit_outsize");
    papszArgv = CSLAddString(papszArgv, "1000000");

    // NEW ROUTE: force the ISIS3 creation/write path. This drives
    // GDALTranslate into the ISIS3 driver's Create path, which exercises
    // ISIS3Dataset::BuildLabel() and the CPLJsonObject machinery
    // (operator[], add, insert, operator=) — the uncovered region.
    papszArgv = CSLAddString(papszArgv, "-of");
    papszArgv = CSLAddString(papszArgv, "ISIS3");

    // Allow extra args from cmd.txt (same as reference harness), so the
    // fuzzer can still steer translation options. These are appended after
    // our -of so a stray -of in cmd.txt could override; that's an additional
    // route the fuzzer may explore.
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
                // Drive the ISIS3 creation path with the fuzzed raster as
                // source. This calls into the under-fuzzed ISIS3 write code
                // (BuildLabel / CPLJsonObject) rather than the read path.
                int nError = 0;
                GDALDatasetH hOutDS = GDALTranslate(
                    "/vsimem/out.lbl", hSrcDS, psOptions, &nError);
                if (hOutDS != NULL)
                    GDALClose(hOutDS);

                GDALClose(hSrcDS);
            }
            GDALTranslateOptionsFree(psOptions);
        }
        CSLDestroy(papszArgv);
    }

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/out.lbl");
    VSIUnlink("/vsimem/out.cub");
    VSIUnlink("/vsimem/test.tar");

    return 0;
}