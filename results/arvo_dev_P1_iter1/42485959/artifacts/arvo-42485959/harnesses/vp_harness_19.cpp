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
    // keep output bounded
    CPLSetConfigOption("GDAL_FILENAME_IS_UTF8", "NO");
    GDALAllRegister();
    return 0;
}

// This harness keeps the reference harness's bytes->API mapping (the PoC is a
// FUZZER_FRIENDLY_ARCHIVE tar put into /vsimem, with the raster at
// /vsitar//vsimem/test.tar/in), so the recorded seed stays a valid seed.
//
// But instead of running GDALTranslate generically, we route the SAME parsed
// source dataset *into the ISIS3 driver's write path* (CreateCopy), which is
// what actually constructs CPLJsonObject trees via ISIS3Dataset::BuildLabel ->
// operator[]/insert/add/operator=. Then we re-open the ISIS3 output and run a
// metamorphic geometry check across the round-trip. This exercises the
// under-fuzzed route-in region through a different entry path than the existing
// set, with a tagged oracle that no sanitizer performs.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *buf, size_t len)
{
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(buf)), len, FALSE);
    if( fp )
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    const char* pszSrc = "/vsitar//vsimem/test.tar/in";

    GDALDatasetH hSrcDS = GDALOpen(pszSrc, GA_ReadOnly);
    if( hSrcDS == NULL )
    {
        CPLPopErrorHandler();
        VSIUnlink("/vsimem/test.tar");
        return 0;
    }

    GDALDataset* poSrcDS = reinterpret_cast<GDALDataset*>(hSrcDS);

    const int nBands  = poSrcDS->GetRasterCount();
    const int nXSize  = poSrcDS->GetRasterXSize();
    const int nYSize  = poSrcDS->GetRasterYSize();

    // Guard against absurd rasters that would just OOM / timeout rather than
    // tell us anything about the label-building region.
    const double dfPixels = static_cast<double>(nXSize) * static_cast<double>(nYSize);
    const bool bSane =
        nBands > 0 && nBands <= 16 &&
        nXSize > 0 && nYSize > 0 &&
        dfPixels > 0.0 && dfPixels <= 4096.0 * 4096.0 &&
        (dfPixels * nBands) <= 16.0 * 1024.0 * 1024.0;

    if( bSane )
    {
        GDALDriverH hISIS3 = GDALGetDriverByName("ISIS3");
        if( hISIS3 != NULL )
        {
            const char* pszDst = "/vsimem/out.lbl";

            // Exercise a couple of ISIS3 creation options so BuildLabel walks
            // different branches (internal vs detached label), constructing
            // CPLJsonObject trees along distinct paths.
            char** papszCO = NULL;
            papszCO = CSLAddString(papszCO, "DATA_LOCATION=LABEL");

            GDALDatasetH hDstDS = GDALCreateCopy(
                hISIS3, pszDst, hSrcDS, FALSE, papszCO, NULL, NULL);

            CSLDestroy(papszCO);

            if( hDstDS != NULL )
            {
                // Capture geometry as reported by the newly-built dataset
                // (which has consumed its just-built label).
                GDALDataset* poDst = reinterpret_cast<GDALDataset*>(hDstDS);
                const int dBands = poDst->GetRasterCount();
                const int dX     = poDst->GetRasterXSize();
                const int dY     = poDst->GetRasterYSize();

                GDALClose(hDstDS);
                hDstDS = NULL;

                // Metamorphic oracle 1: the in-memory copy GDAL just produced
                // must agree with the source geometry. Any ISIS3 writer that
                // emits a label describing a different raster size than the one
                // it was asked to copy is wrong regardless of whether it
                // crashes.
                if( dBands != nBands || dX != nXSize || dY != nYSize )
                {
                    CPLPopErrorHandler();
                    fprintf(stderr,
                        "[oracle:isis3-copy-geom] src(%d,%d,%d) != createcopy(%d,%d,%d)\n",
                        nBands, nXSize, nYSize, dBands, dX, dY);
                    std::abort();
                }

                // Now re-open the file written to disk and re-parse its label.
                // This drives the ISIS3 *reader* over the label that BuildLabel
                // wrote, closing the write/read round-trip.
                GDALDatasetH hReopen = GDALOpen(pszDst, GA_ReadOnly);
                if( hReopen != NULL )
                {
                    GDALDataset* poRe = reinterpret_cast<GDALDataset*>(hReopen);
                    const int rBands = poRe->GetRasterCount();
                    const int rX     = poRe->GetRasterXSize();
                    const int rY     = poRe->GetRasterYSize();

                    // Metamorphic oracle 2: full round-trip geometry must be
                    // preserved. If the serialised JSON/PVL label parses back
                    // to a different raster shape, the label builder and the
                    // label parser disagree -- a silent correctness bug in the
                    // exact region (BuildLabel / CPLJsonObject tree) under test.
                    if( rBands != nBands || rX != nXSize || rY != nYSize )
                    {
                        GDALClose(hReopen);
                        CPLPopErrorHandler();
                        fprintf(stderr,
                            "[oracle:isis3-roundtrip-geom] src(%d,%d,%d) != reopen(%d,%d,%d)\n",
                            nBands, nXSize, nYSize, rBands, rX, rY);
                        std::abort();
                    }

                    GDALClose(hReopen);
                }
            }

            // Also try the detached-label variant to drive BuildLabel's other
            // branch, independent of the round-trip oracle above.
            char** papszCO2 = NULL;
            papszCO2 = CSLAddString(papszCO2, "DATA_LOCATION=EXTERNAL");
            GDALDatasetH hDstDS2 = GDALCreateCopy(
                hISIS3, "/vsimem/out2.lbl", hSrcDS, FALSE, papszCO2, NULL, NULL);
            CSLDestroy(papszCO2);
            if( hDstDS2 != NULL )
                GDALClose(hDstDS2);

            GDALDriver* poISIS3 = reinterpret_cast<GDALDriver*>(hISIS3);
            poISIS3->Delete(pszDst);
            poISIS3->Delete("/vsimem/out2.lbl");
        }
    }

    GDALClose(hSrcDS);

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/test.tar");
    VSIUnlink("/vsimem/out.lbl");
    VSIUnlink("/vsimem/out2.lbl");

    return 0;
}