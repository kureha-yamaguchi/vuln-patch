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

extern "C" int LLVMFuzzerInitialize(int* /*argc*/, char*** argv)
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

// Translate the source dataset into the ISIS3 driver, forcing the write path
// (ISIS3Dataset::Create / BuildLabel, which builds a CPLJsonObject tree via
// insert/add/operator[]/operator=). This is the under-fuzzed sibling of the
// read path the original crash walked.
static void DriveIsis3Write(GDALDatasetH hSrcDS)
{
    if( hSrcDS == NULL )
        return;

    GDALDriverH hDrv = GDALGetDriverByName("ISIS3");
    if( hDrv == NULL )
        return;

    // Keep the output tiny; limit outsize so we don't blow memory.
    char** papszArgv = NULL;
    papszArgv = CSLAddString(papszArgv, "-of");
    papszArgv = CSLAddString(papszArgv, "ISIS3");
    papszArgv = CSLAddString(papszArgv, "-limit_outsize");
    papszArgv = CSLAddString(papszArgv, "1000000");
    // Shrink to keep BuildLabel cheap but still fully exercised.
    papszArgv = CSLAddString(papszArgv, "-outsize");
    papszArgv = CSLAddString(papszArgv, "4");
    papszArgv = CSLAddString(papszArgv, "4");

    GDALTranslateOptions* psOptions =
        GDALTranslateOptionsNew(papszArgv, NULL);
    CSLDestroy(papszArgv);
    if( psOptions == NULL )
        return;

    const char* pszOut = "/vsimem/out_isis3.lbl";
    int bErr = FALSE;
    GDALDatasetH hOutDS = GDALTranslate(pszOut, hSrcDS, psOptions, &bErr);
    GDALTranslateOptionsFree(psOptions);

    if( hOutDS != NULL )
    {
        // Metamorphic / consistency oracle: the dataset we just produced via
        // BuildLabel must re-open with the exact geometry we asked for. Any
        // correct ISIS3 Create/BuildLabel implementation preserves these.
        int nXOut = GDALGetRasterXSize(hOutDS);
        int nYOut = GDALGetRasterYSize(hOutDS);
        int nBOut = GDALGetRasterCount(hOutDS);
        GDALClose(hOutDS);

        GDALDatasetH hReopen = GDALOpenEx(pszOut, GDAL_OF_RASTER,
                                          NULL, NULL, NULL);
        if( hReopen != NULL )
        {
            int nXRe = GDALGetRasterXSize(hReopen);
            int nYRe = GDALGetRasterYSize(hReopen);
            int nBRe = GDALGetRasterCount(hReopen);
            GDALClose(hReopen);

            if( nXRe != nXOut || nYRe != nYOut || nBRe != nBOut )
            {
                fprintf(stderr,
                        "[oracle:isis3-roundtrip] geometry changed across "
                        "write/reopen: wrote %dx%d/%d read %dx%d/%d\n",
                        nXOut, nYOut, nBOut, nXRe, nYRe, nBRe);
                std::abort();
            }
        }
    }

    VSIUnlink(pszOut);
    // ISIS3 may emit a companion .cub; clean best-effort.
    VSIUnlink("/vsimem/out_isis3.cub");
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if( size == 0 )
        return 0;

    // Same bytes-to-API mapping as the reference harness: the raw buffer is a
    // FUZZER_FRIENDLY_ARCHIVE tar exposed through /vsimem, with the member
    // "in" opened as the source dataset.
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        static_cast<vsi_l_offset>(size), FALSE );
    if( fp != NULL )
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // EXPLORE BEFORE ANCHOR: open the source and drive the ISIS3 *write* path
    // first. This reaches BuildLabel / CPLJsonObject::insert/add/operator[]
    // via GDALTranslate -> ISIS3Dataset::Create, a route the existing read
    // harness never walks.
    GDALDatasetH hSrcDS =
        GDALOpen( "/vsitar//vsimem/test.tar/in", GA_ReadOnly );

    if( hSrcDS != NULL )
    {
        DriveIsis3Write(hSrcDS);

        // Also exercise CreateCopy directly on the ISIS3 driver — a different
        // call sequence into the same label-building region.
        GDALDriverH hDrv = GDALGetDriverByName("ISIS3");
        if( hDrv != NULL &&
            GDALGetRasterXSize(hSrcDS) > 0 &&
            GDALGetRasterXSize(hSrcDS) <= 256 &&
            GDALGetRasterYSize(hSrcDS) > 0 &&
            GDALGetRasterYSize(hSrcDS) <= 256 &&
            GDALGetRasterCount(hSrcDS) > 0 &&
            GDALGetRasterCount(hSrcDS) <= 16 )
        {
            const char* pszCopy = "/vsimem/copy_isis3.lbl";
            GDALDatasetH hCopy = GDALCreateCopy(
                hDrv, pszCopy, hSrcDS, FALSE, NULL, NULL, NULL);
            if( hCopy != NULL )
                GDALClose(hCopy);
            VSIUnlink(pszCopy);
            VSIUnlink("/vsimem/copy_isis3.cub");
        }

        GDALClose(hSrcDS);
    }

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/test.tar");
    return 0;
}