/******************************************************************************
 * Sibling-bug harness for ISIS3 ingest / round-trip metamorphic oracle.
 *
 * Root cause under study: the ISIS3 driver builds a nested CPLJsonObject label
 * tree (CPLJsonObject ctor / add / insert / operator[] / operator= and
 * ISIS3Dataset::BuildLabel). The recorded crash was a deep-recursion /
 * fake-stack overflow while constructing that object tree. Rather than
 * re-walking the plain GDALTranslate path (which only re-finds the already
 * reported fake-stack assert), this harness:
 *   - keeps the EXACT bytes-to-API mapping of the reference harness
 *     (VSIFileFromMemBuffer of a tar, then GDALOpen of /vsitar//.../in);
 *   - diverges by driving the opened ISIS3 (or any) dataset through the
 *     CreateCopy / metadata serialisation path which exercises BuildLabel and
 *     the CPLJsonObject tree on the OUTPUT side (a different call sequence /
 *     entry point into the touched region than GDALTranslate alone);
 *   - adds a metamorphic [oracle] check: reopening the just-written ISIS3
 *     product must preserve the raster geometry we asked CreateCopy to write.
 *     A silent disagreement there is a wrong-output bug no sanitizer catches.
 ****************************************************************************/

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
    // ---- same bytes-to-API mapping as the reference harness ----
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        size, FALSE);
    if( fp )
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hSrcDS = GDALOpen("/vsitar//vsimem/test.tar/in", GA_ReadOnly);
    if( hSrcDS == nullptr )
    {
        CPLPopErrorHandler();
        VSIUnlink("/vsimem/test.tar");
        return 0;
    }

    // Guard against absurdly large rasters so we don't just OOM.
    GDALDataset* poSrcDS = reinterpret_cast<GDALDataset*>(hSrcDS);
    const int nXSize = poSrcDS->GetRasterXSize();
    const int nYSize = poSrcDS->GetRasterYSize();
    const int nBands = poSrcDS->GetRasterCount();

    bool bGeomSane =
        nXSize > 0 && nYSize > 0 && nBands > 0 &&
        nXSize <= 4096 && nYSize <= 4096 && nBands <= 16 &&
        static_cast<GIntBig>(nXSize) * nYSize * nBands <= 4 * 1000 * 1000;

    if( bGeomSane )
    {
        GDALDriverH hISIS3 = GDALGetDriverByName("ISIS3");
        if( hISIS3 != nullptr )
        {
            // Drive the OUTPUT side of the region: CreateCopy for the ISIS3
            // driver runs ISIS3Dataset::BuildLabel() and builds the whole
            // CPLJsonObject label tree (add / insert / operator[] / operator=),
            // a different entry path into the touched code than GDALTranslate.
            const char* pszOut = "/vsimem/isis3_out.lbl";
            char** papszCO = nullptr;
            // Exercise external-label and detached modes to vary the tree shape.
            papszCO = CSLSetNameValue(papszCO, "DATA_LOCATION", "EXTERNAL");

            GDALDatasetH hOutDS = GDALCreateCopy(
                hISIS3, pszOut, hSrcDS, FALSE, papszCO, nullptr, nullptr);

            CSLDestroy(papszCO);

            if( hOutDS != nullptr )
            {
                GDALDataset* poOutDS = reinterpret_cast<GDALDataset*>(hOutDS);

                // ---- metamorphic oracle: geometry must be preserved ----
                const int oX = poOutDS->GetRasterXSize();
                const int oY = poOutDS->GetRasterYSize();
                const int oB = poOutDS->GetRasterCount();

                if( oX != nXSize || oY != nYSize || oB != nBands )
                {
                    fprintf(stderr,
                        "[oracle:isis3_createcopy_geometry] "
                        "src=%dx%dx%d out=%dx%dx%d\n",
                        nXSize, nYSize, nBands, oX, oY, oB);
                    std::abort();
                }

                GDALClose(hOutDS);

                // Reopen the freshly written product: this re-enters the ISIS3
                // label ingest (CPLJsonObject tree build on read) via a path
                // whose source is driver-generated, not fuzzer-generated.
                GDALDatasetH hReopen = GDALOpen(pszOut, GA_ReadOnly);
                if( hReopen != nullptr )
                {
                    GDALDataset* poRe = reinterpret_cast<GDALDataset*>(hReopen);
                    const int rX = poRe->GetRasterXSize();
                    const int rY = poRe->GetRasterYSize();
                    const int rB = poRe->GetRasterCount();

                    // Round-trip oracle: write-then-read must agree with what
                    // we wrote. A disagreement is a silent label corruption
                    // in the BuildLabel / CPLJsonObject serialisation.
                    if( rX != nXSize || rY != nYSize || rB != nBands )
                    {
                        fprintf(stderr,
                            "[oracle:isis3_roundtrip_geometry] "
                            "wrote=%dx%dx%d read=%dx%dx%d\n",
                            nXSize, nYSize, nBands, rX, rY, rB);
                        std::abort();
                    }

                    GDALClose(hReopen);
                }
            }

            // Clean up any emitted files.
            VSIUnlink(pszOut);
            VSIUnlink("/vsimem/isis3_out.cub");
            VSIUnlink("/vsimem/isis3_out.cub.lbl");
        }
    }

    GDALClose(hSrcDS);
    CPLPopErrorHandler();
    VSIUnlink("/vsimem/test.tar");
    return 0;
}