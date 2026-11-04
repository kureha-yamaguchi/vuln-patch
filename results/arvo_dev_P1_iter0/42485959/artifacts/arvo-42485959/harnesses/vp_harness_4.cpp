/******************************************************************************
 * Sibling-bug harness for the ISIS3 / CPLJsonObject root cause.
 *
 * The recorded PoC is a FUZZER_FRIENDLY_ARCHIVE tar containing an "in"
 * member whose ISIS3/PDS content is driven into the ISIS3 driver.  The
 * original crash was reached via GDALOpen -> ISIS3 driver -> CPLJsonObject
 * machinery (BuildLabel / operator[] / insert / add).
 *
 * The reference harness only ever OPENS the source and runs GDALTranslate.
 * To probe the same region along a DIFFERENT call path we keep the exact
 * bytes-to-API mapping (buffer -> /vsimem tar -> /vsitar .../in) so the PoC
 * stays a valid seed, but then:
 *   1) open the dataset,
 *   2) exercise metadata / geotransform / band queries (which force the
 *      ISIS3 label objects to be materialised), and
 *   3) drive the WRITE/CREATECOPY path of the ISIS3 driver, which is what
 *      calls ISIS3Dataset::BuildLabel() -> CPLJsonObject operator[]/insert/add,
 *      a route the translate fuzzer never walks.
 *
 * It also adds a metamorphic oracle on geotransform round-tripping through
 * CreateCopy, reported with a tagged [oracle:] marker.
 ******************************************************************************/
#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cmath>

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
    // Keep resource use bounded.
    CPLSetConfigOption("GDAL_CACHEMAX", "16");
    GDALAllRegister();
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // Same bytes-to-API mapping as the reference harness: the whole input is
    // a FUZZER_FRIENDLY_ARCHIVE tar placed into /vsimem; the "in" member is
    // the dataset we drive into the ISIS3 driver.
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)), size, FALSE);
    if (fp != nullptr)
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hSrcDS =
        GDALOpen("/vsitar//vsimem/test.tar/in", GA_ReadOnly);

    if (hSrcDS != nullptr)
    {
        GDALDataset* poSrcDS = reinterpret_cast<GDALDataset*>(hSrcDS);

        // ---- Force materialisation of label / JSON objects via queries. ----
        // These touch the same CPLJsonObject graph the crash frames live in.
        (void)poSrcDS->GetMetadata(nullptr);
        (void)poSrcDS->GetMetadata("json:ISIS3");
        (void)poSrcDS->GetMetadataDomainList();

        double adfGT[6] = {0,0,0,0,0,0};
        bool bHaveGT = (poSrcDS->GetGeoTransform(adfGT) == CE_None);

        const int nBands = poSrcDS->GetRasterCount();
        const int nXSize = poSrcDS->GetRasterXSize();
        const int nYSize = poSrcDS->GetRasterYSize();

        for (int i = 1; i <= nBands && i <= 8; ++i)
        {
            GDALRasterBand* poBand = poSrcDS->GetRasterBand(i);
            if (poBand)
            {
                (void)poBand->GetMetadata(nullptr);
                int bSuccess = FALSE;
                (void)poBand->GetNoDataValue(&bSuccess);
                (void)poBand->GetUnitType();
                (void)poBand->GetOffset(&bSuccess);
                (void)poBand->GetScale(&bSuccess);
            }
        }

        // ---- Drive the ISIS3 WRITE path (BuildLabel -> operator[]/insert/add).
        // Only attempt for sane, small rasters to avoid huge allocations.
        if (nBands > 0 && nBands <= 8 &&
            nXSize > 0 && nXSize <= 256 &&
            nYSize > 0 && nYSize <= 256)
        {
            GDALDriverH hISIS3 = GDALGetDriverByName("ISIS3");
            if (hISIS3 != nullptr)
            {
                // CreateCopy into ISIS3 exercises BuildLabel() which builds
                // the CPLJsonObject tree from the source metadata / label.
                char** papszCO = nullptr;
                papszCO = CSLAddString(papszCO, "DATA_ENCODING=RAW");
                GDALDatasetH hOutDS = GDALCreateCopy(
                    hISIS3, "/vsimem/out.lbl", hSrcDS,
                    FALSE, papszCO, nullptr, nullptr);
                CSLDestroy(papszCO);

                if (hOutDS != nullptr)
                {
                    GDALDataset* poOutDS =
                        reinterpret_cast<GDALDataset*>(hOutDS);

                    // Metamorphic oracle: if the source had a geotransform and
                    // we wrote it out, re-reading the output should preserve it
                    // (any correct ISIS3 round-trip must keep the affine GT).
                    double adfOutGT[6] = {0,0,0,0,0,0};
                    bool bOutGT =
                        (poOutDS->GetGeoTransform(adfOutGT) == CE_None);

                    GDALClose(hOutDS);

                    if (bHaveGT && bOutGT)
                    {
                        // Re-open to compare persisted geotransform.
                        GDALDatasetH hReopen =
                            GDALOpen("/vsimem/out.lbl", GA_ReadOnly);
                        if (hReopen != nullptr)
                        {
                            double adfRe[6] = {0,0,0,0,0,0};
                            if (reinterpret_cast<GDALDataset*>(hReopen)
                                    ->GetGeoTransform(adfRe) == CE_None)
                            {
                                for (int k = 0; k < 6; ++k)
                                {
                                    double a = adfGT[k];
                                    double b = adfRe[k];
                                    if (std::isfinite(a) && std::isfinite(b))
                                    {
                                        double tol =
                                            1e-6 * (1.0 + std::fabs(a));
                                        if (std::fabs(a - b) > tol)
                                        {
                                            fprintf(stderr,
                                                "[oracle:isis3_gt_roundtrip] "
                                                "GT[%d] %.17g != %.17g "
                                                "after CreateCopy\n",
                                                k, a, b);
                                            std::abort();
                                        }
                                    }
                                }
                            }
                            GDALClose(hReopen);
                        }
                    }
                }
            }
        }

        GDALClose(hSrcDS);
    }

    CPLPopErrorHandler();

    // Cleanup the vsimem artefacts so repeated runs don't accumulate memory.
    VSIUnlink("/vsimem/out.lbl");
    VSIUnlink("/vsimem/out.cub");
    VSIUnlink("/vsimem/test.tar");

    return 0;
}