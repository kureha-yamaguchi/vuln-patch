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

static void EnsureInit()
{
    static bool bInit = false;
    if( !bInit )
    {
        CPLSetConfigOption("GDAL_DATA", "/tmp");
        CPLSetConfigOption("CPL_TMPDIR", "/tmp");
        CPLSetConfigOption("DISABLE_OPEN_REAL_NETCDF_FILES", "YES");
        CPLSetConfigOption("GDAL_PDF_RENDERING_OPTIONS", "RASTER,VECTOR");
        CPLSetConfigOption("GDAL_WMS_ABORT_CURL_REQUEST", "YES");
        // Keep deferred strile load path active (INTERNAL_LIBTIFF build) and
        // avoid huge allocations.
        GDALAllRegister();
        bInit = true;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    if( size < 8 )
        return 0;

    // Carve the controlling field(s) from the fuzz bytes:
    //   first byte selects a nodata value family (fuzzer owns it, unclamped)
    //   second byte toggles an extra strip-forcing / blockysize hint
    // The rest is the TIFF payload spliced into the archive "in" member -
    // exactly as the reference harness maps bytes: raw, no re-encoding.
    const uint8_t ctrlNoData = data[0];
    const uint8_t ctrlBlock  = data[1];

    const uint8_t *payload = data + 2;
    size_t payload_len = size - 2;

    // Build the FUZZER_FRIENDLY_ARCHIVE the project's /vsitar layer parses,
    // so GDALOpen("/vsitar//vsimem/xxx.tar/in") sees the spliced TIFF bytes.
    // This matches the recorded PoC's own container header.
    static const char kArchiveHeader[] = "FUZZER_FRIENDLY_ARCHIVE\n";
    static const char kNewFileIn[]     = "***NEWFILE***:in\n";

    std::string archive;
    archive.reserve(sizeof(kArchiveHeader) + sizeof(kNewFileIn) + payload_len);
    archive.append(kArchiveHeader, sizeof(kArchiveHeader) - 1);
    archive.append(kNewFileIn, sizeof(kNewFileIn) - 1);
    archive.append(reinterpret_cast<const char*>(payload), payload_len);

    const char* pszArchive = "/vsimem/wes_test.tar";
    const char* pszSrc     = "/vsitar//vsimem/wes_test.tar/in";
    const char* pszDst     = "/vsimem/wes_out.tif";

    GByte* pabyArchive = static_cast<GByte*>(CPLMalloc(archive.size()));
    memcpy(pabyArchive, archive.data(), archive.size());
    VSILFILE* fp = VSIFileFromMemBuffer(pszArchive, pabyArchive,
                                        archive.size(), TRUE /* take ownership */);
    if( fp == nullptr )
    {
        CPLFree(pabyArchive);
        return 0;
    }
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hSrcDS = GDALOpen(pszSrc, GA_ReadOnly);
    if( hSrcDS != nullptr )
    {
        // Compose a nodata value controlled by the fuzzer. Map the control
        // byte over a spread of representative values (including 0.0, which
        // changes the IGetDataCoverageStatus branch, and non-zero which
        // forces the WriteEncodedStrip empty-block optimization to query
        // IsBlockAvailable(strip)).
        static const double adfNoData[] = {
            0.0, 1.0, 255.0, -1.0, 65535.0, 3.0e38, -9999.0, 128.0
        };
        const double dfNoData = adfNoData[ctrlNoData % (sizeof(adfNoData)/sizeof(adfNoData[0]))];
        char szNoData[64];
        snprintf(szNoData, sizeof(szNoData), "%g", dfNoData);

        // Drive the translate into a STRIPPED GTiff (default: no TILED=YES),
        // with nodata set so bWriteEmptyTiles / IsBlockAvailable(strip) runs
        // during WriteEncodedStrip of the destination. This is a route the
        // generic reference harness does not take (explicit nodata + forced
        // GTiff strip output).
        char** papszArgv = nullptr;

        // Clamp output size so we don't allocate huge rasters.
        papszArgv = CSLAddString(papszArgv, "-limit_outsize");
        papszArgv = CSLAddString(papszArgv, "1000000");

        papszArgv = CSLAddString(papszArgv, "-of");
        papszArgv = CSLAddString(papszArgv, "GTiff");

        // Set nodata (unclamped from fuzz byte) to enable empty-strip path.
        papszArgv = CSLAddString(papszArgv, "-a_nodata");
        papszArgv = CSLAddString(papszArgv, szNoData);

        // Force a small rows-per-strip so many strips exist, maximizing the
        // chance that a block id exceeds the deferred-strile array length.
        papszArgv = CSLAddString(papszArgv, "-co");
        if( (ctrlBlock & 0x1) != 0 )
            papszArgv = CSLAddString(papszArgv, "BLOCKYSIZE=1");
        else
            papszArgv = CSLAddString(papszArgv, "BLOCKYSIZE=16");

        // Keep strip (not tiled) output to exercise WriteEncodedStrip.
        papszArgv = CSLAddString(papszArgv, "-co");
        papszArgv = CSLAddString(papszArgv, "TILED=NO");

        // Optionally request a compression to vary the write path; only use a
        // cheap lossless one controlled by the fuzzer byte.
        if( (ctrlBlock & 0x2) != 0 )
        {
            papszArgv = CSLAddString(papszArgv, "-co");
            papszArgv = CSLAddString(papszArgv, "COMPRESS=NONE");
        }

        GDALTranslateOptions* psOptions =
            GDALTranslateOptionsNew(papszArgv, nullptr);
        if( psOptions != nullptr )
        {
            int bUsageError = FALSE;
            GDALDatasetH hOutDS = GDALTranslate(pszDst, hSrcDS, psOptions,
                                                &bUsageError);
            if( hOutDS != nullptr )
                GDALClose(hOutDS);
            GDALTranslateOptionsFree(psOptions);
        }

        CSLDestroy(papszArgv);
        GDALClose(hSrcDS);
    }

    CPLPopErrorHandler();

    VSIUnlink(pszDst);
    VSIUnlink(pszArchive);

    return 0;
}