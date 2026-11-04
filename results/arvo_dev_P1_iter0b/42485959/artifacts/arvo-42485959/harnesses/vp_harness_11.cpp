/******************************************************************************
 * Sibling-bug harness for the ISIS3 / CPLJsonObject root cause.
 *
 * Root cause (from the crash report): the global object(s) initialised by
 * _GLOBAL__sub_I_isis3dataset.cpp construct CPLJsonObject instances and the
 * ISIS3 driver manipulates them through add()/insert()/operator[]/operator=
 * and BuildLabel().  The reference harness drives GDALTranslate generically.
 *
 * This harness diverges: instead of calling GDALTranslate (the path that
 * re-finds the already-known assert), we drive the SAME PoC bytes through the
 * ISIS3 *write/creation* path (GDALCreateCopy to an ISIS3 output), which is
 * what invokes ISIS3Dataset::BuildLabel() and hence the CPLJsonObject graph
 * routines (add/insert/operator[]/operator=) — an entry path the existing
 * target does not take.  We also add a metamorphic/oracle check on the
 * round-trip of the produced ISIS3 label.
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
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *buf, size_t len);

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

int LLVMFuzzerTestOneInput(const uint8_t *buf, size_t len)
{
    // Keep the reference harness's bytes-to-API mapping: the whole input is a
    // (possibly tar) blob placed in /vsimem and opened as the source dataset.
    VSILFILE* fp = VSIFileFromMemBuffer( "/vsimem/test.tar",
            reinterpret_cast<GByte*>(const_cast<uint8_t*>(buf)), len, FALSE );
    if( fp )
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Open the source dataset exactly like the reference harness does.
    GDALDatasetH hSrcDS = GDALOpen( "/vsitar//vsimem/test.tar/in", GA_ReadOnly );

    if( hSrcDS != NULL )
    {
        GDALDataset* poSrcDS = reinterpret_cast<GDALDataset*>(hSrcDS);

        // Guard against absurd rasters so we don't blow memory / timeout.
        const vsi_l_offset nPix =
            static_cast<vsi_l_offset>(poSrcDS->GetRasterXSize()) *
            poSrcDS->GetRasterYSize();
        const int nBands = poSrcDS->GetRasterCount();

        if( nBands > 0 && nBands <= 16 &&
            poSrcDS->GetRasterXSize() > 0 && poSrcDS->GetRasterYSize() > 0 &&
            nPix <= 1000000 )
        {
            GDALDriverH hISIS3 = GDALGetDriverByName("ISIS3");
            if( hISIS3 != NULL )
            {
                // This CreateCopy drives ISIS3Dataset::BuildLabel(), which
                // builds the CPLJsonObject graph via add()/insert()/
                // operator[]/operator= — the under-fuzzed route-in functions.
                const char* pszOut = "/vsimem/out.lbl";
                GDALDatasetH hOut = GDALCreateCopy(
                    hISIS3, pszOut, hSrcDS,
                    FALSE, NULL, NULL, NULL );

                if( hOut != NULL )
                {
                    // Force full label materialisation.
                    GDALDataset* poOut = reinterpret_cast<GDALDataset*>(hOut);
                    (void)poOut->GetMetadata();
                    GDALClose(hOut);

                    // Metamorphic / oracle check: reopen what we just wrote.
                    // Any correct ISIS3 writer must produce something the
                    // ISIS3 reader can open again, and the raster geometry
                    // must be preserved exactly.  A mismatch means the label
                    // (CPLJsonObject) graph was built inconsistently — a bug
                    // no sanitizer reports.
                    GDALDatasetH hReopen = GDALOpenEx(
                        pszOut, GDAL_OF_RASTER, NULL, NULL, NULL );
                    if( hReopen != NULL )
                    {
                        GDALDataset* poRe =
                            reinterpret_cast<GDALDataset*>(hReopen);

                        const int reX = poRe->GetRasterXSize();
                        const int reY = poRe->GetRasterYSize();
                        const int reB = poRe->GetRasterCount();

                        if( reX != poSrcDS->GetRasterXSize() ||
                            reY != poSrcDS->GetRasterYSize() ||
                            reB != nBands )
                        {
                            fprintf(stderr,
                                "[oracle:isis3-roundtrip] geometry changed "
                                "across write/read: src=%dx%dx%d out=%dx%dx%d\n",
                                poSrcDS->GetRasterXSize(),
                                poSrcDS->GetRasterYSize(), nBands,
                                reX, reY, reB);
                            GDALClose(hReopen);
                            CPLPopErrorHandler();
                            GDALClose(hSrcDS);
                            VSIUnlink("/vsimem/out.lbl");
                            VSIUnlink("/vsimem/test.tar");
                            std::abort();
                        }
                        GDALClose(hReopen);
                    }
                }
                VSIUnlink(pszOut);
                // ISIS3 may emit a companion .cub / raw image file.
                VSIUnlink("/vsimem/out.cub");
            }
        }

        GDALClose(hSrcDS);
    }

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/test.tar");

    return 0;
}