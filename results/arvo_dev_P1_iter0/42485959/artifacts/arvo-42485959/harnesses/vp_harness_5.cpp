/******************************************************************************
 * Sibling-bug harness for the ISIS3 / CPLJsonObject root cause.
 *
 * The recorded PoC is a FUZZER_FRIENDLY_ARCHIVE tar containing an "in" member
 * that is sniffed/opened as an ISIS3 (PDS) raster.  The original crash sits in
 * the CPLJsonObject machinery reached while GDAL parses the ISIS3 label; the
 * reference translate fuzzer only drives GDALTranslate once.
 *
 * To add new evidence we keep the EXACT bytes-to-API mapping of the reference
 * harness (raw buffer -> /vsimem tar, open "/vsitar//vsimem/.../in"), but we
 * diverge on the call sequence:
 *
 *   - We open the SAME source dataset multiple times and drive it through the
 *     ISIS3 label-building path (CreateCopy to the ISIS3 driver, which calls
 *     ISIS3Dataset::BuildLabel -> CPLJsonObject::insert/add/operator[]) instead
 *     of a single GDALTranslate.  That exercises the route-in functions this
 *     set has not yet covered, giving a different stack to the same region.
 *
 *   - We add a metamorphic oracle: GDALGetMetadata(..., "json:ISIS3") must be
 *     stable across two reads of the same dataset.  A correct label serialiser
 *     is idempotent; a divergence (or a NULL that becomes non-NULL) indicates a
 *     JSON object lifetime / aliasing bug of the kind that underlies the crash.
 ******************************************************************************/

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
    // Keep generated rasters tiny so CreateCopy does not blow up resources.
    CPLSetConfigOption("GDAL_NUM_THREADS", "1");
    GDALAllRegister();
    return 0;
}

// Read the ISIS3 label JSON metadata (the BuildLabel serialisation) as a string.
static std::string ReadIsis3Json(GDALDatasetH hDS)
{
    if( hDS == nullptr )
        return std::string();
    char** papszMD = GDALGetMetadata(hDS, "json:ISIS3");
    if( papszMD == nullptr )
        return std::string();
    std::string out;
    for( char** p = papszMD; *p != nullptr; ++p )
    {
        out += *p;
        out += '\n';
    }
    return out;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if( size == 0 )
        return 0;

    // Keep the reference harness's exact byte mapping: raw bytes -> memory tar.
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)), size, FALSE);
    if( fp != nullptr )
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    const char* pszSrc = "/vsitar//vsimem/test.tar/in";

    // ---- Open #1 and read the serialised ISIS3 label JSON. --------------
    GDALDatasetH hSrcDS1 = GDALOpenEx(pszSrc, GDAL_OF_RASTER, nullptr,
                                      nullptr, nullptr);
    std::string json1 = ReadIsis3Json(hSrcDS1);

    // ---- Open #2 (fresh handle) and read it again. ----------------------
    // Idempotence: the same file parsed twice must produce the same label.
    GDALDatasetH hSrcDS2 = GDALOpenEx(pszSrc, GDAL_OF_RASTER, nullptr,
                                      nullptr, nullptr);
    std::string json2 = ReadIsis3Json(hSrcDS2);

    if( hSrcDS1 != nullptr && hSrcDS2 != nullptr )
    {
        // [oracle:isis3-json-stable] Two independent reads of the SAME source
        // must yield identical ISIS3 label JSON.  CPLJsonObject aliasing /
        // lifetime bugs (the root cause of the crash) manifest here as a
        // divergence that no sanitizer flags.
        if( json1 != json2 )
        {
            fprintf(stderr,
                    "[oracle:isis3-json-stable] ISIS3 label JSON differs "
                    "between two reads of the same source (len %zu vs %zu)\n",
                    json1.size(), json2.size());
            std::abort();
        }
    }

    // ---- Drive the SAME dataset through the ISIS3 label-building path. ---
    // CreateCopy into the ISIS3 driver exercises ISIS3Dataset::BuildLabel,
    // which walks CPLJsonObject::insert / add / operator[] / operator= --
    // the route-in functions not yet covered by this set, giving a different
    // call stack into the faulting region than GDALTranslate does.
    if( hSrcDS1 != nullptr )
    {
        GDALDataset* poSrc = reinterpret_cast<GDALDataset*>(hSrcDS1);
        const int nBands = poSrc->GetRasterCount();
        const int nX = poSrc->GetRasterXSize();
        const int nY = poSrc->GetRasterYSize();

        // Bound the work: only attempt CreateCopy on small, sane rasters.
        const long long nPixels =
            static_cast<long long>(nX) * static_cast<long long>(nY);
        if( nBands > 0 && nX > 0 && nY > 0 && nPixels <= 4096 &&
            nBands <= 16 )
        {
            GDALDriverH hDrv = GDALGetDriverByName("ISIS3");
            if( hDrv != nullptr )
            {
                const char* pszDst = "/vsimem/out.lbl";
                char** papszCO = nullptr;
                papszCO = CSLAddString(papszCO, "DATA_LOCATION=EXTERNAL");
                GDALDatasetH hOut = GDALCreateCopy(hDrv, pszDst, hSrcDS1,
                                                  FALSE, papszCO,
                                                  nullptr, nullptr);
                CSLDestroy(papszCO);
                if( hOut != nullptr )
                {
                    // Reading the freshly written label re-runs the JSON
                    // (de)serialisation through the same CPLJsonObject code.
                    (void)ReadIsis3Json(hOut);
                    GDALClose(hOut);
                }
                VSIUnlink(pszDst);
                VSIUnlink("/vsimem/out.cub");
                VSIUnlink("/vsimem/out.raw");
            }
        }
    }

    // ---- Also run the reference GDALTranslate path to keep the anchor. ---
    // This preserves the original route in so the seeded PoC still parses,
    // while everything above adds the new call sequences.
    {
        char** papszArgv = nullptr;
        papszArgv = CSLAddString(papszArgv, "-limit_outsize");
        papszArgv = CSLAddString(papszArgv, "1000000");
        papszArgv = CSLAddString(papszArgv, "-of");
        papszArgv = CSLAddString(papszArgv, "MEM");

        GDALTranslateOptions* psOptions =
            GDALTranslateOptionsNew(papszArgv, nullptr);
        if( psOptions != nullptr && hSrcDS1 != nullptr )
        {
            int bUsageError = FALSE;
            GDALDatasetH hTr = GDALTranslate("/vsimem/translate_out",
                                             hSrcDS1, psOptions,
                                             &bUsageError);
            if( hTr != nullptr )
                GDALClose(hTr);
        }
        if( psOptions != nullptr )
            GDALTranslateOptionsFree(psOptions);
        CSLDestroy(papszArgv);
    }

    if( hSrcDS1 != nullptr )
        GDALClose(hSrcDS1);
    if( hSrcDS2 != nullptr )
        GDALClose(hSrcDS2);

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/test.tar");
    VSIUnlink("/vsimem/translate_out");

    return 0;
}