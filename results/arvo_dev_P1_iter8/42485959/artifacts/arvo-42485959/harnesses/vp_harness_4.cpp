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

static void EnsureInit()
{
    static bool inited = false;
    if (!inited)
    {
        CPLSetConfigOption("GDAL_DATA", "/tmp");
        CPLSetConfigOption("CPL_TMPDIR", "/tmp");
        CPLSetConfigOption("GDAL_WMS_ABORT_CURL_REQUEST", "YES");
        // Keep deferred strile load path active (this is what makes the
        // short-array condition reachable); default build enables it.
        GDALAllRegister();
        inited = true;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    // The fuzz bytes ARE the source "in" TIFF payload (same bytes-to-API
    // mapping as the reference harness: raw buffer, no re-encoding). We only
    // wrap them in our own in-memory archive so we control the translate
    // options and force the TILED=YES write path.
    //
    // The reference harness reads the source from /vsitar//vsimem/test.tar/in
    // and options from /vsitar//vsimem/test.tar/cmd.txt. Rather than fight the
    // tar format, we write the raw payload directly to a vsimem file used as
    // the source dataset, and drive GDALTranslate with options we construct
    // ourselves so the output is a *tiled* GTiff -- the H3 route.

    if (size == 0)
        return 0;

    // Carve tile dimensions from the first bytes so the fuzzer owns them and
    // can push nBlockId (derived from tile geometry) past the deferred-strile
    // array length. Give libFuzzer the whole small-but-dangerous range; do not
    // clamp to "safe" values.
    unsigned tbx = 16;
    unsigned tby = 16;
    const uint8_t *payload = data;
    size_t payload_len = size;
    if (size >= 2)
    {
        // valid GTiff tile dims must be multiples of 16; fuzzer picks the
        // multiplier, allowing 16..4080.
        tbx = (static_cast<unsigned>(data[0]) & 0xFF) * 16u;
        tby = (static_cast<unsigned>(data[1]) & 0xFF) * 16u;
        if (tbx == 0) tbx = 16;
        if (tby == 0) tby = 16;
        payload = data + 2;
        payload_len = size - 2;
    }
    if (payload_len == 0)
        return 0;

    const char *pszSrc = "/vsimem/h3_src";
    const char *pszDst = "/vsimem/h3_dst.tif";

    // Write the source payload into vsimem (library does not own this; we
    // unlink it ourselves at the end).
    VSILFILE *fp = VSIFileFromMemBuffer(
        pszSrc,
        reinterpret_cast<GByte *>(const_cast<uint8_t *>(payload)),
        static_cast<vsi_l_offset>(payload_len), FALSE);
    if (fp == nullptr)
        return 0;
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hSrcDS = GDALOpen(pszSrc, GA_ReadOnly);
    if (hSrcDS == nullptr)
    {
        CPLPopErrorHandler();
        VSIUnlink(pszSrc);
        return 0;
    }

    // Build translate options that force a TILED GTiff output. The empty-tile
    // / no-data optimization in GTiffDataset::WriteEncodedTile consults
    // IsBlockAvailable(tile) for the source band state -- the H3 sibling site.
    char **papszArgv = nullptr;
    papszArgv = CSLAddString(papszArgv, "-limit_outsize");
    papszArgv = CSLAddString(papszArgv, "1000000");
    papszArgv = CSLAddString(papszArgv, "-of");
    papszArgv = CSLAddString(papszArgv, "GTiff");
    papszArgv = CSLAddString(papszArgv, "-co");
    papszArgv = CSLAddString(papszArgv, "TILED=YES");

    char szBX[32];
    char szBY[32];
    snprintf(szBX, sizeof(szBX), "BLOCKXSIZE=%u", tbx);
    snprintf(szBY, sizeof(szBY), "BLOCKYSIZE=%u", tby);
    papszArgv = CSLAddString(papszArgv, "-co");
    papszArgv = CSLAddString(papszArgv, szBX);
    papszArgv = CSLAddString(papszArgv, "-co");
    papszArgv = CSLAddString(papszArgv, szBY);

    // Also set a nodata so the empty-block optimization engages the
    // IsBlockAvailable consult inside WriteEncodedTile.
    papszArgv = CSLAddString(papszArgv, "-a_nodata");
    papszArgv = CSLAddString(papszArgv, "0");

    GDALTranslateOptions *psOptions = nullptr;
    try
    {
        psOptions = GDALTranslateOptionsNew(papszArgv, nullptr);
    }
    catch (...)
    {
        CSLDestroy(papszArgv);
        GDALClose(hSrcDS);
        CPLPopErrorHandler();
        VSIUnlink(pszSrc);
        return 0;
    }

    if (psOptions != nullptr)
    {
        GDALDatasetH hOutDS = nullptr;
        try
        {
            // This drives GDALTranslate -> GDALCreateCopy -> GTiffDataset::
            // CreateCopy into a tiled output. CreateCopy's whole-raster copy
            // and the tiled WriteEncodedTile empty-tile path both reach
            // IsBlockAvailable against the (malicious) source strip arrays.
            int bUsageError = FALSE;
            hOutDS = GDALTranslate(pszDst, hSrcDS, psOptions, &bUsageError);
        }
        catch (...)
        {
            hOutDS = nullptr;
        }

        if (hOutDS != nullptr)
        {
            try
            {
                GDALClose(hOutDS);
            }
            catch (...)
            {
            }
        }

        GDALTranslateOptionsFree(psOptions);
    }

    CSLDestroy(papszArgv);

    try
    {
        GDALClose(hSrcDS);
    }
    catch (...)
    {
    }

    CPLPopErrorHandler();

    VSIUnlink(pszSrc);
    VSIUnlink(pszDst);

    return 0;
}