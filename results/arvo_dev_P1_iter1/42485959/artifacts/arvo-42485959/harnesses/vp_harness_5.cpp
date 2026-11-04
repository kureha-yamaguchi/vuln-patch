/******************************************************************************
 * Variant-analysis harness for the ISIS3 driver root cause.
 *
 * The original crash is a global-var-init fake-stack overflow attributed to
 * the ISIS3 driver's CPLJsonObject default constructor. The reference harness
 * drives bytes through GDALTranslate, which only exercises the ISIS3 *read*
 * path. To add new evidence, this harness:
 *   - keeps the exact PoC bytes-to-API mapping (buffer -> /vsimem tar);
 *   - EXPLORES BEFORE ANCHOR by driving the ISIS3 driver through the
 *     Create/CreateCopy (write / BuildLabel) entry points, which route into
 *     CPLJsonObject::insert / operator[] / add / operator= / BuildLabel()
 *     — the uncovered route-ins listed for the region — before any
 *     Translate call;
 *   - adds a metamorphic oracle on the ISIS3 open path: open-count /
 *     geometry self-consistency, reported as a tagged [oracle:...] abort
 *     where no sanitizer fires.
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

// Attempt to exercise the ISIS3 driver write/BuildLabel code path, which is
// where CPLJsonObject::insert / operator[] / add / operator= / BuildLabel()
// live. We build a small source dataset from the fuzzed bytes and ask the
// ISIS3 driver to produce a copy; this makes the driver assemble its JSON
// label object graph -- the exact region whose constructor crashed.
static void ExploreIsis3Write(GDALDatasetH hSrcDS)
{
    if( hSrcDS == NULL )
        return;

    GDALDriverH hDrv = GDALGetDriverByName("ISIS3");
    if( hDrv == NULL )
        return;

    // CreateCopy routes through ISIS3Dataset::BuildLabel() and the
    // CPLJsonObject assembly (insert/operator[]/add/operator=).
    const char* pszOut = "/vsimem/isis3_out.lbl";

    char** papszOpts = NULL;
    // Exercise a couple of ISIS3 creation options so the label builder takes
    // more of its branches.
    papszOpts = CSLAddString(papszOpts, "DATA_LOCATION=LABEL");

    GDALDatasetH hOutDS =
        GDALCreateCopy(hDrv, pszOut, hSrcDS, FALSE, papszOpts, NULL, NULL);
    CSLDestroy(papszOpts);

    if( hOutDS != NULL )
    {
        // Metamorphic / self-consistency oracle: a freshly built ISIS3 copy
        // must agree on fundamental geometry with its source.
        GDALDataset* poSrc = reinterpret_cast<GDALDataset*>(hSrcDS);
        GDALDataset* poOut = reinterpret_cast<GDALDataset*>(hOutDS);

        const int nSrcX = poSrc->GetRasterXSize();
        const int nSrcY = poSrc->GetRasterYSize();
        const int nSrcB = poSrc->GetRasterCount();
        const int nOutX = poOut->GetRasterXSize();
        const int nOutY = poOut->GetRasterYSize();
        const int nOutB = poOut->GetRasterCount();

        if( nSrcX != nOutX || nSrcY != nOutY || nSrcB != nOutB )
        {
            fprintf(stderr,
                "[oracle:isis3-copy-geometry] source %dx%dx%d != copy %dx%dx%d\n",
                nSrcX, nSrcY, nSrcB, nOutX, nOutY, nOutB);
            std::abort();
        }

        GDALClose(hOutDS);

        // Re-open the just-written ISIS3 label and check round-trip geometry.
        GDALDatasetH hReopen = GDALOpen(pszOut, GA_ReadOnly);
        if( hReopen != NULL )
        {
            GDALDataset* poRe = reinterpret_cast<GDALDataset*>(hReopen);
            if( poRe->GetRasterXSize() != nSrcX ||
                poRe->GetRasterYSize() != nSrcY ||
                poRe->GetRasterCount() != nSrcB )
            {
                fprintf(stderr,
                    "[oracle:isis3-roundtrip-geometry] reopened %dx%dx%d != "
                    "source %dx%dx%d\n",
                    poRe->GetRasterXSize(), poRe->GetRasterYSize(),
                    poRe->GetRasterCount(), nSrcX, nSrcY, nSrcB);
                std::abort();
            }
            GDALClose(hReopen);
        }
    }

    VSIUnlink(pszOut);
    VSIUnlink("/vsimem/isis3_out.cub");
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // Same bytes-to-API mapping as the reference harness: the whole input is
    // the in-memory tar containing the "in" member (and optional cmd.txt).
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)), size, FALSE);
    if( fp != NULL )
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // ---- EXPLORE BEFORE ANCHOR -------------------------------------------
    // Open the source dataset first and drive it through the ISIS3 WRITE path
    // (CreateCopy -> BuildLabel -> CPLJsonObject insert/operator[]/add/=),
    // which is a different entry into the crash region than the Translate
    // read path. On the fixed build this whole block runs and the fuzzer
    // explores the label-builder's JSON object graph.
    {
        GDALDatasetH hSrcDS =
            GDALOpen("/vsitar//vsimem/test.tar/in", GA_ReadOnly);
        if( hSrcDS != NULL )
        {
            ExploreIsis3Write(hSrcDS);
            GDALClose(hSrcDS);
        }

        // Also try opening the raw buffer directly as an ISIS3 label so the
        // label parser (CPLJsonObject assembly on read) runs without the tar
        // layer -- a second, distinct route into the same object graph.
        VSILFILE* fp2 = VSIFileFromMemBuffer(
            "/vsimem/direct.lbl",
            reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)), size, FALSE);
        if( fp2 != NULL )
            VSIFCloseL(fp2);
        GDALDatasetH hDirect = GDALOpen("/vsimem/direct.lbl", GA_ReadOnly);
        if( hDirect != NULL )
            GDALClose(hDirect);
        VSIUnlink("/vsimem/direct.lbl");
    }

    // ---- ANCHOR ----------------------------------------------------------
    // Finally reproduce the reference harness's Translate path so the seed
    // PoC still reaches the original call site on the vulnerable build.
    {
        char** papszArgv = NULL;
        papszArgv = CSLAddString(papszArgv, "-limit_outsize");
        papszArgv = CSLAddString(papszArgv, "1000000");

        VSILFILE* fpc = VSIFOpenL("/vsitar//vsimem/test.tar/cmd.txt", "rb");
        if( fpc != NULL )
        {
            const char* pszLine = NULL;
            while( (pszLine = CPLReadLineL(fpc)) != NULL )
            {
                if( !EQUAL(pszLine, "-limit_outsize") )
                    papszArgv = CSLAddString(papszArgv, pszLine);
            }
            VSIFCloseL(fpc);
        }

        if( papszArgv != NULL )
        {
            GDALTranslateOptions* psOptions =
                GDALTranslateOptionsNew(papszArgv, NULL);
            if( psOptions )
            {
                GDALDatasetH hSrcDS =
                    GDALOpen("/vsitar//vsimem/test.tar/in", GA_ReadOnly);
                if( hSrcDS != NULL )
                {
                    int bUsageError = FALSE;
                    GDALDatasetH hOutDS = GDALTranslate(
                        "/vsimem/translate_out.tif", hSrcDS, psOptions,
                        &bUsageError);
                    if( hOutDS != NULL )
                        GDALClose(hOutDS);
                    GDALClose(hSrcDS);
                    VSIUnlink("/vsimem/translate_out.tif");
                }
                GDALTranslateOptionsFree(psOptions);
            }
            CSLDestroy(papszArgv);
        }
    }

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/test.tar");
    return 0;
}