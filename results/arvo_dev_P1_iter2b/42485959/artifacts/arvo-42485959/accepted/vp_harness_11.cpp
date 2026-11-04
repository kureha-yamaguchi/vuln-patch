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
    GDALAllRegister();
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // Keep the same bytes-to-API mapping as the reference harness: the input
    // is a (possibly tar) memory file that the GDAL machinery parses. We anchor
    // on exactly that construction so the recorded PoC remains a valid seed.
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        size, FALSE);
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // ----- Route in: open the source dataset (same anchor as reference) -----
    GDALDatasetH hSrcDS = GDALOpen("/vsitar//vsimem/test.tar/in", GA_ReadOnly);

    if (hSrcDS == NULL)
    {
        // Fall back to opening the raw buffer directly, giving the fuzzer a
        // second parse route when the tar wrapper is absent/invalid.
        hSrcDS = GDALOpen("/vsimem/test.tar", GA_ReadOnly);
    }

    if (hSrcDS != NULL)
    {
        // Guard against absurd rasters that would just OOM without exercising
        // the label-building machinery.
        int nBands = GDALGetRasterCount(hSrcDS);
        int nXSize = GDALGetRasterXSize(hSrcDS);
        int nYSize = GDALGetRasterYSize(hSrcDS);

        if (nBands >= 0 && nBands <= 16 &&
            nXSize >= 1 && nXSize <= 4096 &&
            nYSize >= 1 && nYSize <= 4096 &&
            (static_cast<vsi_l_offset>(nXSize) * nYSize) <= 1000000)
        {
            // NEW ROUTE: drive the parsed dataset into the ISIS3 *write* path.
            // GDALCreateCopy on the ISIS3 driver invokes ISIS3Dataset::BuildLabel()
            // and the CPLJsonObject insert / operator[] / operator= machinery,
            // which the read-only GDALTranslate route never reaches.
            GDALDriverH hISIS3 = GDALGetDriverByName("ISIS3");
            if (hISIS3 != NULL)
            {
                // Derive some creation options from the input bytes so the
                // fuzzer can steer BuildLabel's optional-metadata branches.
                char** papszOptions = NULL;

                // DATA_LOCATION: EXTERNAL / GEOTIFF / LABEL exercise different
                // label-construction branches in BuildLabel().
                if (size > 0)
                {
                    const unsigned char sel = data[0] & 0x03;
                    const char* loc = "LABEL";
                    if (sel == 1) loc = "EXTERNAL";
                    else if (sel == 2) loc = "GEOTIFF";
                    papszOptions = CSLSetNameValue(papszOptions,
                                                   "DATA_LOCATION", loc);
                }

                if (size > 1 && (data[1] & 0x01))
                {
                    papszOptions = CSLSetNameValue(papszOptions,
                                                   "USE_SRC_LABEL", "YES");
                }
                else
                {
                    papszOptions = CSLSetNameValue(papszOptions,
                                                   "USE_SRC_LABEL", "NO");
                }

                if (size > 2 && (data[2] & 0x01))
                {
                    papszOptions = CSLSetNameValue(papszOptions,
                                                   "USE_SRC_HISTORY", "YES");
                }

                // Build a label string fragment from the tail of the input so
                // the JSON-object label parsing paths receive fuzzed content.
                if (size > 4)
                {
                    size_t frag = size - 4;
                    if (frag > 256) frag = 256;
                    char* buf = static_cast<char*>(CPLMalloc(frag + 1));
                    memcpy(buf, data + 4, frag);
                    buf[frag] = '\0';
                    // Strip embedded NULs to keep it a valid C string value.
                    for (size_t i = 0; i < frag; ++i)
                        if (buf[i] == '\0') buf[i] = ' ';
                    papszOptions = CSLSetNameValue(papszOptions,
                                                   "COMMENT", buf);
                    CPLFree(buf);
                }

                const char* pszOut = "/vsimem/out.lbl";
                GDALDatasetH hOutDS =
                    GDALCreateCopy(hISIS3, pszOut, hSrcDS,
                                   FALSE, papszOptions, NULL, NULL);
                if (hOutDS != NULL)
                {
                    GDALClose(hOutDS);
                }

                CSLDestroy(papszOptions);
                VSIUnlink(pszOut);
                VSIUnlink("/vsimem/out.cub");
                VSIUnlink("/vsimem/out.tif");
            }
        }

        GDALClose(hSrcDS);
    }

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/test.tar");
    return 0;
}