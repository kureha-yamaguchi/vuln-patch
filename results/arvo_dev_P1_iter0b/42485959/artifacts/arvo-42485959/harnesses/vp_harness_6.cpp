/******************************************************************************
 * Sibling-bug fuzzer for the ISIS3 driver CPLJsonObject path in GDAL.
 *
 * Root cause (from the crash report): the ISIS3 driver's JSON label
 * machinery (CPLJsonObject + BuildLabel + operator[]/insert/add/operator=)
 * is reachable through the public GDAL API when an ISIS3 dataset is
 * opened/created/translated. We anchor on the reference harness's
 * bytes->/vsimem/test.tar->GDALOpen mapping (so the recorded PoC remains a
 * valid seed) and then diverge: instead of only GDALTranslate, we drive the
 * SAME parsed dataset state into ISIS3Dataset::BuildLabel() via the public
 * CreateCopy()/Create() entry points (ISIS3 is a creatable driver that
 * builds its label through the touched CPLJsonObject region), and into
 * metadata/overview query paths that exercise operator[]/insert. We also add
 * a metamorphic oracle: round-tripping a dataset through the ISIS3 driver
 * and reopening it must preserve raster geometry, which any correct label
 * builder guarantees.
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
    // Keep generated rasters tiny so CreateCopy/BuildLabel stay cheap.
    CPLSetConfigOption("GDAL_CACHEMAX", "16");
    GDALAllRegister();
    return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *buf, size_t len)
{
    // 1) Same bytes->buffer mapping as the reference harness so the recorded
    //    PoC seed stays meaningful.
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(buf)), len, FALSE);
    if (fp != nullptr)
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // 2) Open the embedded "in" file exactly like the reference harness; this
    //    is what lets the ISIS3 driver parse its label (the touched region).
    GDALDatasetH hSrcDS = GDALOpen("/vsitar//vsimem/test.tar/in", GA_ReadOnly);

    if (hSrcDS != nullptr)
    {
        GDALDataset* poSrcDS = reinterpret_cast<GDALDataset*>(hSrcDS);

        const int nBands = poSrcDS->GetRasterCount();
        const int nXSize = poSrcDS->GetRasterXSize();
        const int nYSize = poSrcDS->GetRasterYSize();

        // Keep the geometry sane and bounded; BuildLabel iterates per-band.
        const bool bReasonable =
            nBands > 0 && nBands <= 16 &&
            nXSize > 0 && nXSize <= 256 &&
            nYSize > 0 && nYSize <= 256 &&
            (static_cast<vsi_l_offset>(nBands) * nXSize * nYSize) <= 1000000;

        if (bReasonable)
        {
            // 3) DIVERGENCE: drive the SAME parsed dataset into
            //    ISIS3Dataset::BuildLabel() through the public CreateCopy
            //    entry point of the ISIS3 driver. This is a different call
            //    path into the CPLJsonObject region (operator[]/insert/add/
            //    operator= all run inside BuildLabel), giving a distinct
            //    stack to any fault there.
            GDALDriver* poISIS3 =
                GetGDALDriverManager()->GetDriverByName("ISIS3");
            if (poISIS3 != nullptr)
            {
                const char* pszOut = "/vsimem/out.lbl";

                // Vary create options from the fuzzed input so the label
                // builder's branches (external/detached labels, data types,
                // metadata tags) get exercised. Carve a couple of control
                // bytes from the tail of the input.
                char** papszCO = nullptr;
                if (len >= 2)
                {
                    const uint8_t c0 = buf[len - 1];
                    const uint8_t c1 = buf[len - 2];
                    papszCO = CSLSetNameValue(
                        papszCO, "DATA_LOCATION",
                        (c0 & 1) ? "EXTERNAL" : "LABEL");
                    papszCO = CSLSetNameValue(
                        papszCO, "USE_SRC_LABEL",
                        (c1 & 1) ? "YES" : "NO");
                    papszCO = CSLSetNameValue(
                        papszCO, "USE_SRC_MAPPING",
                        (c1 & 2) ? "YES" : "NO");
                    papszCO = CSLSetNameValue(
                        papszCO, "USE_SRC_HISTORY",
                        (c0 & 2) ? "YES" : "NO");
                    papszCO = CSLSetNameValue(
                        papszCO, "LABELING_METHOD",
                        (c0 & 4) ? "ATTACHED" : "DETACHED");
                }

                // CreateCopy -> ISIS3Dataset::Create/CreateCopy -> BuildLabel
                // -> CPLJsonObject region.
                GDALDatasetH hCopy = GDALCreateCopy(
                    reinterpret_cast<GDALDriverH>(poISIS3),
                    pszOut, hSrcDS, FALSE, papszCO, nullptr, nullptr);

                if (hCopy != nullptr)
                {
                    GDALDataset* poCopy =
                        reinterpret_cast<GDALDataset*>(hCopy);
                    const int nOutBands = poCopy->GetRasterCount();
                    const int nOutX = poCopy->GetRasterXSize();
                    const int nOutY = poCopy->GetRasterYSize();

                    // Touch per-band metadata so operator[]/insert paths run
                    // again at query time.
                    for (int i = 1; i <= nOutBands && i <= 16; ++i)
                    {
                        GDALRasterBand* poBand = poCopy->GetRasterBand(i);
                        if (poBand)
                        {
                            poBand->GetMetadata();
                            poBand->GetDescription();
                            int bHasNoData = FALSE;
                            poBand->GetNoDataValue(&bHasNoData);
                        }
                    }
                    poCopy->GetMetadata();

                    GDALClose(hCopy);

                    // 4) METAMORPHIC ORACLE: a correct ISIS3 label builder
                    //    must round-trip raster geometry. Reopen the written
                    //    product and compare. If CreateCopy claimed success
                    //    but the label it built describes a different cube,
                    //    the label machinery is inconsistent in a way no
                    //    sanitizer flags.
                    if (nOutBands == nBands &&
                        nOutX == nXSize && nOutY == nYSize)
                    {
                        GDALDatasetH hRe =
                            GDALOpen(pszOut, GA_ReadOnly);
                        if (hRe != nullptr)
                        {
                            GDALDataset* poRe =
                                reinterpret_cast<GDALDataset*>(hRe);
                            const int reB = poRe->GetRasterCount();
                            const int reX = poRe->GetRasterXSize();
                            const int reY = poRe->GetRasterYSize();
                            GDALClose(hRe);

                            if (reB != nBands || reX != nXSize ||
                                reY != nYSize)
                            {
                                fprintf(stderr,
                                    "[oracle:isis3_label_roundtrip] "
                                    "geometry mismatch after CreateCopy: "
                                    "src(%d,%d,%d) copy(%d,%d,%d) "
                                    "reopen(%d,%d,%d)\n",
                                    nBands, nXSize, nYSize,
                                    nOutBands, nOutX, nOutY,
                                    reB, reX, reY);
                                CSLDestroy(papszCO);
                                GDALClose(hSrcDS);
                                CPLPopErrorHandler();
                                VSIUnlink(pszOut);
                                VSIUnlink("/vsimem/out.cub");
                                VSIUnlink("/vsimem/test.tar");
                                std::abort();
                            }
                        }
                    }
                }

                CSLDestroy(papszCO);
                VSIUnlink(pszOut);
                VSIUnlink("/vsimem/out.cub");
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