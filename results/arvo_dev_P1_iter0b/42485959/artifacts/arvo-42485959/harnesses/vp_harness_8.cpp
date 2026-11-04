/******************************************************************************
 * GDAL ISIS3 sibling-bug fuzzer.
 *
 * Root cause under analysis: the ISIS3 driver's label-handling / JSON object
 * construction path (CPLJsonObject in isis3dataset.cpp) is reachable when the
 * driver opens an ISIS3 dataset and then writes/reconstructs a label (e.g. via
 * CreateCopy, which drives ISIS3Dataset::BuildLabel() -> CPLJsonObject
 * operator[]/insert/add/operator=). The original crash was found by the plain
 * translate path. Here we instead drive the SAME PoC bytes through a DIFFERENT
 * entry/call sequence: Open -> ISIS3 CreateCopy (BuildLabel), which exercises
 * the uncovered operator[]/insert/add/operator= routes into CPLJsonObject.
 *
 * We also add a metamorphic oracle on the ISIS3 round-trip: for any ISIS3
 * dataset the driver can re-emit, the raster geometry of the re-opened copy
 * must match the source. A mismatch is a correctness bug no sanitizer catches.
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

extern "C" int LLVMFuzzerInitialize(int* /*argc*/, char*** argv)
{
    const char* exe_path = (*argv)[0];
    CPLSetConfigOption("GDAL_DATA", CPLGetPath(exe_path));
    CPLSetConfigOption("CPL_TMPDIR", "/tmp");
    CPLSetConfigOption("DISABLE_OPEN_REAL_NETCDF_FILES", "YES");
    CPLSetConfigOption("GDAL_PDF_RENDERING_OPTIONS", "RASTER,VECTOR");
    CPLSetConfigOption("GDAL_WMS_ABORT_CURL_REQUEST", "YES");
    // Keep generated rasters tiny so CreateCopy doesn't explode.
    CPLSetConfigOption("GDAL_CACHEMAX", "16");
    GDALAllRegister();
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // Keep the reference harness's bytes-to-API mapping: the raw buffer is
    // mounted as a tar archive in /vsimem, exactly as the seed PoC expects.
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        static_cast<vsi_l_offset>(size), FALSE);
    if( fp != nullptr )
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Open the embedded source the same way the reference harness does.
    GDALDatasetH hSrcDS =
        GDALOpen("/vsitar//vsimem/test.tar/in", GA_ReadOnly);

    if( hSrcDS != nullptr )
    {
        GDALDataset* poSrcDS = reinterpret_cast<GDALDataset*>(hSrcDS);

        const int nBands = poSrcDS->GetRasterCount();
        const int nXSize = poSrcDS->GetRasterXSize();
        const int nYSize = poSrcDS->GetRasterYSize();

        // Guard against huge or degenerate rasters; CreateCopy of ISIS3 walks
        // BuildLabel() regardless, which is the region we care about.
        const bool bSane =
            nBands >= 0 && nBands <= 16 &&
            nXSize >= 0 && nXSize <= 4096 &&
            nYSize >= 0 && nYSize <= 4096 &&
            (static_cast<vsi_l_offset>(nBands) * (nXSize ? nXSize : 1) *
             (nYSize ? nYSize : 1)) <= 1000000;

        if( bSane )
        {
            GDALDriverH hDrv = GDALGetDriverByName("ISIS3");
            if( hDrv != nullptr )
            {
                // DIFFERENT CALL PATH: CreateCopy into the ISIS3 driver drives
                // ISIS3Dataset::BuildLabel() -> CPLJsonObject operator[]/
                // insert/add/operator=, the uncovered routes into the crash
                // frame. This differs from the translate path that found the
                // original crash.
                const char* pszOut = "/vsimem/isis3_out.lbl";

                char** papszCO = nullptr;
                // Exercise both detached and attached label layouts; the
                // detached one builds a richer CPLJsonObject tree.
                papszCO = CSLSetNameValue(papszCO, "DATA_LOCATION",
                    (size & 1) ? "EXTERNAL" : "LABEL");

                GDALDatasetH hOutDS = GDALCreateCopy(
                    hDrv, pszOut, hSrcDS, FALSE, papszCO, nullptr, nullptr);

                CSLDestroy(papszCO);

                if( hOutDS != nullptr )
                {
                    GDALDataset* poOutDS =
                        reinterpret_cast<GDALDataset*>(hOutDS);

                    const int nOutBands = poOutDS->GetRasterCount();
                    const int nOutX     = poOutDS->GetRasterXSize();
                    const int nOutY     = poOutDS->GetRasterYSize();

                    // ----- Metamorphic oracle -----
                    // Any correct raster driver must preserve geometry on a
                    // straight copy. BuildLabel() writes these dimensions into
                    // the ISIS3 label; a divergence means the label-building
                    // JSON path mangled them.
                    if( nOutBands != nBands ||
                        nOutX != nXSize ||
                        nOutY != nYSize )
                    {
                        fprintf(stderr,
                            "[oracle:isis3-geometry] source=(%d,%d,%d) "
                            "copy=(%d,%d,%d) mismatch after ISIS3 CreateCopy\n",
                            nBands, nXSize, nYSize,
                            nOutBands, nOutX, nOutY);
                        std::abort();
                    }

                    GDALClose(hOutDS);
                }

                // Also try to re-open the freshly-built label so the ISIS3
                // open path re-parses the JSON tree BuildLabel() just wrote,
                // exercising operator[]/add on read-back too.
                GDALDatasetH hReopen = GDALOpen(pszOut, GA_ReadOnly);
                if( hReopen != nullptr )
                    GDALClose(hReopen);

                VSIUnlink(pszOut);
                // detached raster, if any
                VSIUnlink("/vsimem/isis3_out.cub");
            }
        }

        GDALClose(hSrcDS);
    }

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/test.tar");

    return 0;
}