#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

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

// This harness keeps the reference harness's bytes-to-API mapping (the whole
// buffer becomes a /vsimem tar that GDALOpen parses), so the recorded PoC
// remains a valid seed and still exercises the ISIS3 driver's static JSON
// object construction path (CPLJsonObject / BuildLabel region).
//
// It diverges from the reference target by routing the SAME parsed dataset
// through a DIFFERENT entry/call sequence:
//   * instead of only GDALTranslate, it drives the opened source dataset
//     back out through the ISIS3 *writer* (CreateCopy with driver "ISIS3"),
//     which is the only public path that invokes ISIS3Dataset::BuildLabel()
//     -> CPLJsonObject::operator[] / insert / add / operator= -- the
//     uncovered route-in functions named in the root-cause region.
//   * it then re-opens the written product and runs a metamorphic oracle:
//     the raster geometry (band count / X / Y) read back from an ISIS3
//     round-trip must agree with the source, for any correct writer.
//
// So a crash here lands on a DIFFERENT stack (through BuildLabel and the JSON
// mutation helpers, not through the generic GDALTranslate path), and the
// tagged oracle fires on a wrong-output round-trip no sanitizer would catch.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)), size, FALSE);
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Keep the output rasters small to avoid huge allocations / timeouts.
    CPLSetConfigOption("GDAL_LIMIT_OUTSIZE", "1000000");

    GDALDatasetH hSrcDS = GDALOpen("/vsitar//vsimem/test.tar/in", GA_ReadOnly);
    if (hSrcDS != NULL)
    {
        GDALDataset* poSrcDS = reinterpret_cast<GDALDataset*>(hSrcDS);

        const int nBands = poSrcDS->GetRasterCount();
        const int nXSize = poSrcDS->GetRasterXSize();
        const int nYSize = poSrcDS->GetRasterYSize();

        // Guard against absurd geometry that would blow up the writer's
        // allocation unrelated to the JSON construction path we target.
        const bool bSane =
            nBands > 0 && nBands <= 16 &&
            nXSize > 0 && nXSize <= 2048 &&
            nYSize > 0 && nYSize <= 2048 &&
            (static_cast<double>(nBands) * nXSize * nYSize) < 4.0e6;

        if (bSane)
        {
            GDALDriverH hDrv = GDALGetDriverByName("ISIS3");
            if (hDrv != NULL)
            {
                const char* pszOut = "/vsimem/isis3_out.lbl";

                // This CreateCopy drives ISIS3Dataset::BuildLabel(), which
                // mutates CPLJsonObject via operator[] / insert / add /
                // operator= -- the uncovered route-in functions.
                GDALDatasetH hOut = GDALCreateCopy(
                    hDrv, pszOut, hSrcDS, FALSE, NULL, NULL, NULL);

                if (hOut != NULL)
                {
                    GDALDataset* poOut = reinterpret_cast<GDALDataset*>(hOut);

                    const int oBands = poOut->GetRasterCount();
                    const int oXSize = poOut->GetRasterXSize();
                    const int oYSize = poOut->GetRasterYSize();

                    GDALClose(hOut);

                    // ---- metamorphic oracle on in-memory product ----
                    if (oBands != nBands || oXSize != nXSize ||
                        oYSize != nYSize)
                    {
                        fprintf(stderr,
                            "[oracle:isis3-createcopy-geometry] "
                            "src(%d,%d,%d) != out(%d,%d,%d)\n",
                            nBands, nXSize, nYSize,
                            oBands, oXSize, oYSize);
                        std::abort();
                    }

                    // ---- round-trip oracle: re-open the written label ----
                    GDALDatasetH hReopen = GDALOpen(pszOut, GA_ReadOnly);
                    if (hReopen != NULL)
                    {
                        GDALDataset* poRe =
                            reinterpret_cast<GDALDataset*>(hReopen);
                        const int rBands = poRe->GetRasterCount();
                        const int rXSize = poRe->GetRasterXSize();
                        const int rYSize = poRe->GetRasterYSize();
                        GDALClose(hReopen);

                        if (rBands != nBands || rXSize != nXSize ||
                            rYSize != nYSize)
                        {
                            fprintf(stderr,
                                "[oracle:isis3-roundtrip-geometry] "
                                "src(%d,%d,%d) != reopen(%d,%d,%d)\n",
                                nBands, nXSize, nYSize,
                                rBands, rXSize, rYSize);
                            std::abort();
                        }
                    }
                }

                // Clean any outputs the writer may have produced.
                GDALDeleteDataset(hDrv, pszOut);
                VSIUnlink(pszOut);
            }
        }

        GDALClose(hSrcDS);
    }

    CPLSetConfigOption("GDAL_LIMIT_OUTSIZE", NULL);
    CPLPopErrorHandler();

    VSIUnlink("/vsimem/test.tar");
    VSIUnlink("/vsimem/isis3_out.lbl");

    return 0;
}