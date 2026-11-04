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

// Carve a small integer out of the payload so mutations can steer
// the raster geometry that BuildLabel() will have to describe.
static int carve_dim(const uint8_t* p, size_t n, size_t off, int lo, int hi)
{
    if (off + 1 >= n) return lo;
    unsigned v = (static_cast<unsigned>(p[off]) << 8) | p[off + 1];
    int range = hi - lo + 1;
    return lo + static_cast<int>(v % static_cast<unsigned>(range));
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // Anchor: keep the reference harness's bytes->API mapping, feeding the
    // raw (data,size) into a /vsimem tar that the ISIS3-capable openers read.
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)), size, FALSE);
    if (fp) VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // EXPLORE #1: Open the embedded "in" member directly as a source dataset,
    // same as the reference harness does, but then drive the ISIS3 *writer*
    // (BuildLabel + label serialisation) which the translate fuzzer's
    // GA_ReadOnly path never exercises.
    GDALDatasetH hSrcDS = GDALOpen("/vsitar//vsimem/test.tar/in", GA_ReadOnly);

    // The ISIS3 driver's BuildLabel() / CPLJsonObject machinery is reached
    // on CreateCopy to the ISIS3 format. Push the fuzzed source dataset
    // through it so insert()/operator[]/operator=/BuildLabel() all run.
    GDALDriverH hISIS3 = GDALGetDriverByName("ISIS3");
    if (hSrcDS != nullptr && hISIS3 != nullptr)
    {
        // Let mutations choose a few option toggles that change which label
        // keys BuildLabel() inserts/overwrites.
        char** papszCO = nullptr;
        if (size > 0 && (data[0] & 0x01))
            papszCO = CSLSetNameValue(papszCO, "DATA_LOCATION", "EXTERNAL");
        if (size > 1 && (data[1] & 0x01))
            papszCO = CSLSetNameValue(papszCO, "USE_SRC_LABEL", "YES");
        if (size > 2 && (data[2] & 0x01))
            papszCO = CSLSetNameValue(papszCO, "USE_SRC_MAPPING", "YES");

        GDALDatasetH hOutDS = GDALCreateCopy(
            hISIS3, "/vsimem/out.lbl", hSrcDS, FALSE, papszCO,
            nullptr, nullptr);

        if (hOutDS != nullptr)
        {
            // Force the label to be written (flush) so BuildLabel() output is
            // serialised, then re-open and check a round-trip invariant.
            GDALFlushCache(hOutDS);

            int nXOut = GDALGetRasterXSize(hOutDS);
            int nYOut = GDALGetRasterYSize(hOutDS);
            int nBOut = GDALGetRasterCount(hOutDS);
            int nXSrc = GDALGetRasterXSize(hSrcDS);
            int nYSrc = GDALGetRasterYSize(hSrcDS);
            int nBSrc = GDALGetRasterCount(hSrcDS);

            GDALClose(hOutDS);

            // [oracle:isis3-roundtrip-geom] A faithful CreateCopy + BuildLabel
            // must preserve raster geometry: the dimensions the label encodes
            // must equal the source's. No sanitizer checks this; a fix that
            // merely silences the overflow but mangles the label fails here.
            GDALDatasetH hReopen = GDALOpen("/vsimem/out.lbl", GA_ReadOnly);
            if (hReopen != nullptr)
            {
                int nXr = GDALGetRasterXSize(hReopen);
                int nYr = GDALGetRasterYSize(hReopen);
                int nBr = GDALGetRasterCount(hReopen);

                if (nXOut == nXSrc && nYOut == nYSrc && nBOut == nBSrc &&
                    nXSrc > 0 && nYSrc > 0 && nBSrc > 0)
                {
                    if (nXr != nXSrc || nYr != nYSrc || nBr != nBSrc)
                    {
                        CPLPopErrorHandler();
                        fprintf(stderr,
                            "[oracle:isis3-roundtrip-geom] label geometry "
                            "disagrees: src=%dx%dx%d reopen=%dx%dx%d\n",
                            nXSrc, nYSrc, nBSrc, nXr, nYr, nBr);
                        std::abort();
                    }
                }
                GDALClose(hReopen);
            }
        }
        CSLDestroy(papszCO);
    }

    if (hSrcDS != nullptr)
        GDALClose(hSrcDS);

    // EXPLORE #2: Drive a synthetic in-memory source (dimensions carved from
    // the fuzz input) through the ISIS3 writer independently of whether the
    // tar member opened. This reaches BuildLabel()/CPLJsonObject on a
    // different entry path (MEM -> ISIS3 CreateCopy) with attacker-influenced
    // geometry, so the stack into the JSON object machinery differs from the
    // GDALOpen-based path the original crash walked.
    if (size >= 6)
    {
        int nX = carve_dim(data, size, 0, 1, 64);
        int nY = carve_dim(data, size, 2, 1, 64);
        int nBands = carve_dim(data, size, 4, 1, 4);

        GDALDriverH hMEM = GDALGetDriverByName("MEM");
        if (hMEM != nullptr && hISIS3 != nullptr)
        {
            GDALDatasetH hMemDS = GDALCreate(hMEM, "", nX, nY, nBands,
                                             GDT_Byte, nullptr);
            if (hMemDS != nullptr)
            {
                // Attach metadata so BuildLabel() has keys to insert/overwrite.
                GDALSetMetadataItem(hMemDS, "PRODUCT_ID", "FUZZ", nullptr);

                char** papszCO2 = nullptr;
                if (size > 4 && (data[4] & 0x01))
                    papszCO2 = CSLSetNameValue(papszCO2, "DATA_LOCATION",
                                               "GEOTIFF");

                GDALDatasetH hOut2 = GDALCreateCopy(
                    hISIS3, "/vsimem/out2.lbl", hMemDS, FALSE, papszCO2,
                    nullptr, nullptr);
                if (hOut2 != nullptr)
                {
                    GDALFlushCache(hOut2);
                    GDALClose(hOut2);
                }
                CSLDestroy(papszCO2);
                GDALClose(hMemDS);
            }
        }
    }

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/test.tar");
    VSIUnlink("/vsimem/out.lbl");
    VSIUnlink("/vsimem/out2.lbl");
    // ISIS3 may emit a sidecar for external data.
    VSIUnlink("/vsimem/out.cub");
    VSIUnlink("/vsimem/out2.cub");

    return 0;
}