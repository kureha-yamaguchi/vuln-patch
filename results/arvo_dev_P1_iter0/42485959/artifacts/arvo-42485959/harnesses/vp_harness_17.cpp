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

// Metamorphic / sibling-path harness for the ISIS3 driver.
//
// The original crash sits inside CPLJsonObject construction reached from the
// ISIS3 label machinery.  The existing harness only walks the READ path via
// GDALTranslate's generic driving.  Here we keep the SAME bytes-to-API mapping
// (raw buffer -> /vsimem tar -> /vsitar/.../in) but drive the input through the
// ISIS3 WRITE path (CreateCopy to ISIS3), which forces ISIS3Dataset::BuildLabel()
// and the CPLJsonObject::add / operator[] / operator= / insert chain the read
// path never reaches.  We also round-trip and assert geometry invariance.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *buf, size_t len)
{
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(buf)), len, FALSE);
    if (fp) VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hSrcDS =
        GDALOpen("/vsitar//vsimem/test.tar/in", GA_ReadOnly);

    if (hSrcDS != nullptr)
    {
        GDALDataset* poSrcDS = reinterpret_cast<GDALDataset*>(hSrcDS);

        const int nBands = poSrcDS->GetRasterCount();
        const int nX = poSrcDS->GetRasterXSize();
        const int nY = poSrcDS->GetRasterYSize();

        // Guard against absurd output sizes so CreateCopy doesn't balloon;
        // mirror the reference harness's limit philosophy.
        const vsi_l_offset nPix =
            static_cast<vsi_l_offset>(nX) * static_cast<vsi_l_offset>(nY);

        if (nBands > 0 && nBands <= 256 && nPix > 0 && nPix <= 1000000)
        {
            GDALDriverH hISIS3 = GDALGetDriverByName("ISIS3");
            if (hISIS3 != nullptr)
            {
                // Exercise a couple of ISIS3 creation options that influence
                // BuildLabel()'s CPLJsonObject usage, selected by a fuzzed byte.
                const unsigned char sel = (len > 0) ? buf[0] : 0;
                char** papszCO = nullptr;
                papszCO = CSLAddString(papszCO,
                    (sel & 1) ? "DATA_LOCATION=EXTERNAL"
                              : "DATA_LOCATION=LABEL");
                papszCO = CSLAddString(papszCO,
                    (sel & 2) ? "USE_SRC_LABEL=YES"
                              : "USE_SRC_LABEL=NO");
                papszCO = CSLAddString(papszCO,
                    (sel & 4) ? "USE_SRC_MAPPING=YES"
                              : "USE_SRC_MAPPING=NO");

                const char* pszDst = "/vsimem/out.lbl";

                // --- WRITE PATH: drives BuildLabel() + CPLJsonObject ops ---
                GDALDatasetH hOutDS =
                    GDALCreateCopy(hISIS3, pszDst, hSrcDS,
                                   FALSE, papszCO, nullptr, nullptr);

                if (hOutDS != nullptr)
                {
                    GDALDataset* poOutDS =
                        reinterpret_cast<GDALDataset*>(hOutDS);

                    const int oBands = poOutDS->GetRasterCount();
                    const int oX = poOutDS->GetRasterXSize();
                    const int oY = poOutDS->GetRasterYSize();

                    // [oracle:isis3-copy-geom] A correct CreateCopy of a raster
                    // dataset must preserve band count and pixel dimensions.
                    // No sanitizer checks this; a fix that silently truncates
                    // or mangles the label-driven geometry would slip past.
                    if (oBands != nBands || oX != nX || oY != nY)
                    {
                        fprintf(stderr,
                            "[oracle:isis3-copy-geom] geometry changed across "
                            "CreateCopy: src(%d,%d,%d) out(%d,%d,%d)\n",
                            nBands, nX, nY, oBands, oX, oY);
                        std::abort();
                    }

                    GDALClose(hOutDS);

                    // --- RE-OPEN the written label: second pass through the
                    //     ISIS3 label parser / CPLJsonObject construction on
                    //     output we ourselves generated (re-entrant use). ---
                    GDALDatasetH hReDS = GDALOpen(pszDst, GA_ReadOnly);
                    if (hReDS != nullptr)
                    {
                        GDALDataset* poReDS =
                            reinterpret_cast<GDALDataset*>(hReDS);

                        const int rBands = poReDS->GetRasterCount();
                        const int rX = poReDS->GetRasterXSize();
                        const int rY = poReDS->GetRasterYSize();

                        // [oracle:isis3-roundtrip-geom] Round-trip through the
                        // ISIS3 label must be geometry-idempotent.
                        if (rBands != nBands || rX != nX || rY != nY)
                        {
                            fprintf(stderr,
                                "[oracle:isis3-roundtrip-geom] geometry not "
                                "preserved on reopen: src(%d,%d,%d) "
                                "reopen(%d,%d,%d)\n",
                                nBands, nX, nY, rBands, rX, rY);
                            std::abort();
                        }

                        GDALClose(hReDS);
                    }
                }

                CSLDestroy(papszCO);
            }
        }

        GDALClose(hSrcDS);
    }

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/out.lbl");
    VSIUnlink("/vsimem/out.cub");
    VSIUnlink("/vsimem/test.tar");

    return 0;
}