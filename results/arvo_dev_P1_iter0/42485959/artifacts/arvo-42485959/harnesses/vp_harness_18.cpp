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
    // Keep the reference harness's bytes->API mapping: the whole buffer is a
    // (possibly FUZZER_FRIENDLY_ARCHIVE) tar mounted in /vsimem, whose member
    // "in" is the source dataset. This preserves the recorded PoC as a valid
    // seed. We diverge by driving the parsed state into the ISIS3 *write* path
    // (CreateCopy -> ISIS3Dataset::BuildLabel -> CPLJsonObject operator[]/
    // insert/add), the uncovered route-in frames, instead of GDALTranslate.

    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)), size, FALSE);
    if (fp)
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hSrcDS =
        GDALOpen("/vsitar//vsimem/test.tar/in", GA_ReadOnly);

    if (hSrcDS != nullptr)
    {
        GDALDataset* poSrcDS = reinterpret_cast<GDALDataset*>(hSrcDS);

        const int nBands = poSrcDS->GetRasterCount();
        const int nXSize = poSrcDS->GetRasterXSize();
        const int nYSize = poSrcDS->GetRasterYSize();

        // Guard against pathological sizes to avoid OOM/timeout that are not
        // the bug we are chasing. Only proceed for modest rasters.
        vsi_l_offset nPix =
            static_cast<vsi_l_offset>(nXSize) * nYSize;
        if (nBands > 0 && nBands <= 16 &&
            nXSize > 0 && nYSize > 0 &&
            nPix <= 4096 * 4096 / 4 &&
            (nPix * nBands) <= (1u << 22))
        {
            GDALDriverH hISIS3 = GDALGetDriverByName("ISIS3");
            if (hISIS3 != nullptr)
            {
                // Vary creation options from the fuzzed bytes so mutations
                // explore different BuildLabel() code paths. The "in" source
                // may itself be ISIS3 (round trip) or any other format
                // (cross-format label synthesis) -- both drive BuildLabel().
                char** papszOptions = nullptr;

                // Choose DATA_LOCATION based on a byte of the input.
                const unsigned char sel = (size > 0) ? data[size - 1] : 0;
                switch (sel & 3)
                {
                    case 0:
                        papszOptions = CSLSetNameValue(
                            papszOptions, "DATA_LOCATION", "LABEL");
                        break;
                    case 1:
                        papszOptions = CSLSetNameValue(
                            papszOptions, "DATA_LOCATION", "EXTERNAL");
                        break;
                    case 2:
                        papszOptions = CSLSetNameValue(
                            papszOptions, "DATA_LOCATION", "GEOTIFF");
                        break;
                    default:
                        break; // default location
                }

                // Toggle USE_SRC_LABEL to force/avoid merging the source
                // label JSON into the new label -> different operator[] / add.
                papszOptions = CSLSetNameValue(
                    papszOptions, "USE_SRC_LABEL",
                    (sel & 4) ? "YES" : "NO");

                // Optionally request a history / comment so the label tree
                // grows deeper, stressing nested CPLJsonObject insertion.
                if (sel & 8)
                    papszOptions = CSLSetNameValue(
                        papszOptions, "COMMENT", "fuzz");

                const char* pszOut = "/vsimem/out.lbl";

                GDALDatasetH hOutDS = GDALCreateCopy(
                    hISIS3, pszOut, hSrcDS,
                    FALSE, papszOptions, nullptr, nullptr);

                if (hOutDS != nullptr)
                {
                    GDALDataset* poOutDS =
                        reinterpret_cast<GDALDataset*>(hOutDS);

                    // ----- metamorphic oracle on the write path -----
                    // A correct BuildLabel()+CreateCopy must preserve the
                    // fundamental raster geometry. Any implementation that
                    // silently drops or corrupts band/size metadata while
                    // emitting a "successful" dataset is wrong regardless of
                    // whether a sanitizer fires.
                    const int outBands = poOutDS->GetRasterCount();
                    const int outX     = poOutDS->GetRasterXSize();
                    const int outY     = poOutDS->GetRasterYSize();

                    if (outX != nXSize || outY != nYSize ||
                        outBands != nBands)
                    {
                        fprintf(stderr,
                            "[oracle:isis3-geometry] CreateCopy changed raster "
                            "geometry: src=%dx%dx%d out=%dx%dx%d\n",
                            nXSize, nYSize, nBands, outX, outY, outBands);
                        std::abort();
                    }

                    GDALClose(hOutDS);

                    // Reopen the freshly written ISIS3 label: BuildLabel()
                    // produced JSON that the ISIS3 *reader* parses again
                    // (another CPLJsonObject construction path). If the
                    // driver wrote a label it cannot itself read back while
                    // claiming success, that is a round-trip violation.
                    GDALDatasetH hReopen = GDALOpen(pszOut, GA_ReadOnly);
                    if (hReopen != nullptr)
                    {
                        GDALDataset* poRe =
                            reinterpret_cast<GDALDataset*>(hReopen);
                        const int rBands = poRe->GetRasterCount();
                        const int rX = poRe->GetRasterXSize();
                        const int rY = poRe->GetRasterYSize();

                        if (rX != nXSize || rY != nYSize ||
                            rBands != nBands)
                        {
                            fprintf(stderr,
                                "[oracle:isis3-roundtrip] reopen of written "
                                "ISIS3 label disagrees with source: "
                                "src=%dx%dx%d reopened=%dx%dx%d\n",
                                nXSize, nYSize, nBands, rX, rY, rBands);
                            std::abort();
                        }
                        GDALClose(hReopen);
                    }
                }

                CSLDestroy(papszOptions);
            }
        }

        GDALClose(hSrcDS);
    }

    CPLPopErrorHandler();

    // Clean up /vsimem artifacts so repeated invocations don't accumulate.
    VSIUnlink("/vsimem/out.lbl");
    VSIUnlink("/vsimem/out.cub");
    VSIUnlink("/vsimem/out.tif");
    VSIUnlink("/vsimem/test.tar");

    return 0;
}