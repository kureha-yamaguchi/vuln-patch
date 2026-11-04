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
    GDALAllRegister();
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // Keep the reference harness's bytes->API mapping: the whole input is a
    // tar in /vsimem, and "in" inside it is the source raster. This keeps the
    // recorded PoC a valid seed.
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)), size, FALSE);
    if (fp)
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hSrcDS = GDALOpen("/vsitar//vsimem/test.tar/in", GA_ReadOnly);

    if (hSrcDS != nullptr)
    {
        GDALDataset* poSrcDS = reinterpret_cast<GDALDataset*>(hSrcDS);

        // Clamp to avoid huge allocations / timeouts while still exercising the
        // ISIS3 label builder for any non-trivial raster geometry.
        const int nBands = poSrcDS->GetRasterCount();
        const int nXSize = poSrcDS->GetRasterXSize();
        const int nYSize = poSrcDS->GetRasterYSize();

        const bool reasonable =
            nBands >= 0 && nBands <= 16 &&
            nXSize > 0 && nXSize <= 2048 &&
            nYSize > 0 && nYSize <= 2048 &&
            (static_cast<vsi_l_offset>(nXSize) * nYSize *
             (nBands ? nBands : 1)) <= 4000000;

        if (reasonable && nBands > 0)
        {
            GDALDriverH hISIS3 = GDALGetDriverByName("ISIS3");
            if (hISIS3 != nullptr)
            {
                // Route A: CreateCopy into the ISIS3 driver. This calls
                // ISIS3Dataset::BuildLabel(), which constructs CPLJsonObject
                // instances (the crash-frame constructor) via a path the
                // generic gdal_translate fuzzer never takes.
                const char* pszOut = "/vsimem/out.lbl";

                char** papszCO = nullptr;
                // Exercise external/attached label variants, each of which
                // drives BuildLabel through slightly different code.
                papszCO = CSLSetNameValue(papszCO, "DATA_LOCATION", "LABEL");

                GDALDatasetH hOutDS = GDALCreateCopy(
                    hISIS3, pszOut, hSrcDS, FALSE, papszCO, nullptr, nullptr);

                CSLDestroy(papszCO);

                if (hOutDS != nullptr)
                {
                    GDALDataset* poOutDS =
                        reinterpret_cast<GDALDataset*>(hOutDS);

                    // Capture geometry before close for metamorphic check.
                    const int outBands = poOutDS->GetRasterCount();
                    const int outX = poOutDS->GetRasterXSize();
                    const int outY = poOutDS->GetRasterYSize();

                    GDALClose(hOutDS);

                    // Oracle: the raster geometry produced by BuildLabel's
                    // writer must survive a round-trip. Any correct ISIS3
                    // writer preserves band count and dimensions from the
                    // source; a label built from a corrupted/overrun
                    // CPLJsonObject could emit inconsistent dimensions.
                    if (outBands != nBands || outX != nXSize || outY != nYSize)
                    {
                        fprintf(stderr,
                                "[oracle:isis3_geom] createcopy geometry "
                                "disagrees with source: src(%d,%d,%d) "
                                "out(%d,%d,%d)\n",
                                nBands, nXSize, nYSize,
                                outBands, outX, outY);
                        std::abort();
                    }

                    // Route B: reopen the freshly-written ISIS3 label. The
                    // reader re-parses the label we just serialized, driving
                    // CPLJsonObject operator[]/insert/add on data that our own
                    // BuildLabel produced -- a different entry into the region.
                    GDALDatasetH hReopen = GDALOpen(pszOut, GA_ReadOnly);
                    if (hReopen != nullptr)
                    {
                        GDALDataset* poRe =
                            reinterpret_cast<GDALDataset*>(hReopen);

                        const int reBands = poRe->GetRasterCount();
                        const int reX = poRe->GetRasterXSize();
                        const int reY = poRe->GetRasterYSize();

                        GDALClose(hReopen);

                        // Oracle: write-then-read must be idempotent in
                        // geometry. If the on-disk label we built cannot be
                        // read back with identical dimensions, BuildLabel and
                        // the reader disagree about the structure the
                        // CPLJsonObject tree encodes.
                        if (reBands != outBands || reX != outX || reY != outY)
                        {
                            fprintf(stderr,
                                    "[oracle:isis3_roundtrip] reopen geometry "
                                    "disagrees with written: out(%d,%d,%d) "
                                    "reopen(%d,%d,%d)\n",
                                    outBands, outX, outY,
                                    reBands, reX, reY);
                            std::abort();
                        }
                    }
                }

                VSIUnlink(pszOut);
                VSIUnlink("/vsimem/out.cub");
            }
        }

        GDALClose(hSrcDS);
    }

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/test.tar");

    return 0;
}