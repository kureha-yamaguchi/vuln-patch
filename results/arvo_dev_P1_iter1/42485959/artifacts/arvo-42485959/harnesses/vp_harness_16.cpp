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

// Keep the reference harness's bytes->API mapping EXACTLY: the raw (data,size)
// buffer becomes the in-memory tar that the PoC was shaped for. We then diverge
// by routing the parsed raster into the ISIS3 *write* path (CreateCopy ->
// ISIS3Dataset::BuildLabel -> CPLJsonObject insert/operator[]/operator=/add),
// a call sequence the original generic translate harness never makes, and add a
// metamorphic open->write->reopen oracle.
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *buf, size_t len)
{
    // 1) Anchor: same bytes-to-API mapping as the reference harness.
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(buf)), len, FALSE);
    if( fp )
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // 2) EXPLORE BEFORE ANCHOR: open the source raster read-only.
    GDALDatasetH hSrcDS = GDALOpen("/vsitar//vsimem/test.tar/in", GA_ReadOnly);

    if( hSrcDS != nullptr )
    {
        GDALDataset* poSrcDS = reinterpret_cast<GDALDataset*>(hSrcDS);

        // Guard against oversized rasters so we do not time out / OOM before
        // reaching the interesting write path.
        const int nBands = poSrcDS->GetRasterCount();
        const vsi_l_offset nX = static_cast<vsi_l_offset>(poSrcDS->GetRasterXSize());
        const vsi_l_offset nY = static_cast<vsi_l_offset>(poSrcDS->GetRasterYSize());
        vsi_l_offset nPix = nX * nY;
        bool bSane = (nBands >= 0 && nBands <= 16 &&
                      nX > 0 && nY > 0 && nPix > 0 && nPix <= 1000000);

        if( bSane )
        {
            GDALDriverH hISIS3 = GDALGetDriverByName("ISIS3");
            if( hISIS3 != nullptr )
            {
                // ----- First write: drives BuildLabel + CPLJsonObject tree.
                // This is the distinct route-in: ISIS3Dataset::BuildLabel()
                // constructs/assigns/inserts CPLJsonObject instances, the exact
                // region named by the crash, via a call path (CreateCopy) that
                // the generic translate harness never exercises.
                char** papszCO = nullptr;
                // Exercise multiple BuildLabel sub-paths deterministically from
                // the input bytes so mutations vary which label branches run.
                if( len > 0 && (buf[0] & 1) )
                    papszCO = CSLAddString(papszCO, "DATA_LOCATION=EXTERNAL");
                else
                    papszCO = CSLAddString(papszCO, "DATA_LOCATION=LABEL");
                if( len > 1 && (buf[1] & 1) )
                    papszCO = CSLAddString(papszCO, "USE_SRC_LABEL=YES");
                else
                    papszCO = CSLAddString(papszCO, "USE_SRC_LABEL=NO");

                const char* pszOut1 = "/vsimem/isis3_out1.lbl";
                GDALDatasetH hOut1 = GDALCreateCopy(
                    hISIS3, pszOut1, hSrcDS, FALSE, papszCO, nullptr, nullptr);

                if( hOut1 != nullptr )
                {
                    GDALDataset* poOut1 = reinterpret_cast<GDALDataset*>(hOut1);
                    const int nOutBands = poOut1->GetRasterCount();
                    const int nOutX = poOut1->GetRasterXSize();
                    const int nOutY = poOut1->GetRasterYSize();

                    // Close (flushes label, final BuildLabel work).
                    GDALClose(hOut1);

                    // 3) METAMORPHIC ORACLE: a correct ISIS3 writer must round
                    // -trip the raster geometry through its own label. Reopen
                    // what we just wrote and compare band/size against the
                    // values the dataset itself just reported on write. Any
                    // disagreement means BuildLabel emitted a label that does
                    // not describe the data it wrote -- a wrong-output sibling
                    // of the label-construction bug, which no sanitizer flags.
                    GDALDatasetH hReopen = GDALOpen(pszOut1, GA_ReadOnly);
                    if( hReopen != nullptr )
                    {
                        GDALDataset* poRe = reinterpret_cast<GDALDataset*>(hReopen);
                        const int rBands = poRe->GetRasterCount();
                        const int rX = poRe->GetRasterXSize();
                        const int rY = poRe->GetRasterYSize();

                        if( rBands != nOutBands || rX != nOutX || rY != nOutY )
                        {
                            fprintf(stderr,
                                "[oracle:isis3-label-roundtrip] "
                                "written(%d,%d,%d) != reopened(%d,%d,%d)\n",
                                nOutBands, nOutX, nOutY, rBands, rX, rY);
                            std::abort();
                        }

                        // ----- Second write from the reopened dataset: this
                        // re-enters BuildLabel with a source that already has an
                        // ISIS3 label attached, exercising USE_SRC_LABEL and the
                        // CPLJsonObject operator=/operator[] merge paths again
                        // (re-entrant use of the same region).
                        char** papszCO2 = nullptr;
                        papszCO2 = CSLAddString(papszCO2, "USE_SRC_LABEL=YES");
                        const char* pszOut2 = "/vsimem/isis3_out2.lbl";
                        GDALDatasetH hOut2 = GDALCreateCopy(
                            hISIS3, pszOut2, hReopen, FALSE, papszCO2,
                            nullptr, nullptr);
                        if( hOut2 != nullptr )
                        {
                            GDALDataset* poOut2 =
                                reinterpret_cast<GDALDataset*>(hOut2);
                            const int r2Bands = poOut2->GetRasterCount();
                            const int r2X = poOut2->GetRasterXSize();
                            const int r2Y = poOut2->GetRasterYSize();

                            // Idempotence oracle: copying an ISIS3 raster to
                            // ISIS3 again must preserve geometry.
                            if( r2Bands != rBands || r2X != rX || r2Y != rY )
                            {
                                fprintf(stderr,
                                    "[oracle:isis3-copy-idempotent] "
                                    "src(%d,%d,%d) != copy(%d,%d,%d)\n",
                                    rBands, rX, rY, r2Bands, r2X, r2Y);
                                std::abort();
                            }
                            GDALClose(hOut2);
                        }
                        CSLDestroy(papszCO2);
                        GDALClose(hReopen);
                        VSIUnlink(pszOut2);
                    }
                    VSIUnlink(pszOut1);
                    // Clean up possible external data file.
                    VSIUnlink("/vsimem/isis3_out1.cub");
                }
                else
                {
                    VSIUnlink(pszOut1);
                }
                CSLDestroy(papszCO);
            }
        }

        GDALClose(hSrcDS);
    }

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/test.tar");
    return 0;
}