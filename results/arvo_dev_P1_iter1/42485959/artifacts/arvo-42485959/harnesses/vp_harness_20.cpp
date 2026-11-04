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

// Read the serialized ISIS3 label (PVL text) that the driver attaches as metadata.
static char* GrabLabel(GDALDatasetH hDS)
{
    if( hDS == nullptr )
        return nullptr;
    // ISIS3 driver exposes the full label via the "json:ISIS3" metadata domain
    char** papszMD = GDALGetMetadata(hDS, "json:ISIS3");
    if( papszMD != nullptr && papszMD[0] != nullptr )
        return CPLStrdup(papszMD[0]);
    return nullptr;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if( size == 0 || size > 10 * 1024 * 1024 )
        return 0;

    // SAME bytes-to-API mapping as the reference harness: the whole input is a
    // FUZZER_FRIENDLY_ARCHIVE tar image mounted in /vsimem and read via /vsitar.
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        static_cast<vsi_l_offset>(size), FALSE );
    if( fp )
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    const char* pszSrc = "/vsitar//vsimem/test.tar/in";

    // ---- EXPLORE BEFORE ANCHOR ----
    // Open the source (this parses the ISIS3 label, building CPLJsonObject trees)
    // but drive it through write/translate-to-ISIS3 paths that the generic
    // translate fuzzer does NOT exercise: GDALTranslate to an ISIS3 output,
    // which invokes ISIS3Dataset::BuildLabel / operator[] / add / insert.
    GDALDatasetH hSrcDS = GDALOpen(pszSrc, GA_ReadOnly);

    char* pszLabelBefore = nullptr;
    char* pszLabelAfter  = nullptr;

    if( hSrcDS != nullptr )
    {
        // Snapshot the label serialization produced on read.
        pszLabelBefore = GrabLabel(hSrcDS);

        // Build translate options steering output to the ISIS3 driver with a
        // tiny clamped size. This drives BuildLabel() on the write side -- a
        // different entry path into the CPLJsonObject region than the read-only
        // parse the original crash walked.
        char** papszArgv = nullptr;
        papszArgv = CSLAddString(papszArgv, "-of");
        papszArgv = CSLAddString(papszArgv, "ISIS3");
        papszArgv = CSLAddString(papszArgv, "-outsize");
        papszArgv = CSLAddString(papszArgv, "1");
        papszArgv = CSLAddString(papszArgv, "1");
        papszArgv = CSLAddString(papszArgv, "-ot");
        papszArgv = CSLAddString(papszArgv, "Byte");
        papszArgv = CSLAddString(papszArgv, "-b");
        papszArgv = CSLAddString(papszArgv, "1");

        GDALTranslateOptions* psOptions =
            GDALTranslateOptionsNew(papszArgv, nullptr);
        if( psOptions != nullptr )
        {
            int bUsageError = FALSE;
            GDALDatasetH hOutDS = GDALTranslate(
                "/vsimem/out.lbl", hSrcDS, psOptions, &bUsageError );
            if( hOutDS != nullptr )
            {
                // Read the freshly written label back: this round-trips the
                // CPLJsonObject tree through BuildLabel -> serialize -> parse.
                pszLabelAfter = GrabLabel(hOutDS);
                GDALClose(hOutDS);
            }
            GDALTranslateOptionsFree(psOptions);
        }
        CSLDestroy(papszArgv);

        // ---- METAMORPHIC / INVARIANT ORACLE ----
        // Re-open the written ISIS3 product and re-serialize its label. A
        // correct label serializer is idempotent: re-reading and re-emitting a
        // label it just wrote must yield the identical PVL text. A divergence
        // (that is not an outright parse failure) indicates the nested-object
        // construction in BuildLabel/operator[]/add/insert lost or reordered
        // structure -- a silent sibling of the overflow root cause that no
        // sanitizer flags.
        if( pszLabelAfter != nullptr )
        {
            GDALDatasetH hReDS = GDALOpen("/vsimem/out.lbl", GA_ReadOnly);
            if( hReDS != nullptr )
            {
                char* pszLabelReread = GrabLabel(hReDS);
                if( pszLabelReread != nullptr )
                {
                    if( strcmp(pszLabelAfter, pszLabelReread) != 0 )
                    {
                        fprintf(stderr,
                            "[oracle:isis3-label-idempotence] "
                            "re-serialized label differs from written label\n");
                        CPLFree(pszLabelAfter);
                        CPLFree(pszLabelReread);
                        if( pszLabelBefore ) CPLFree(pszLabelBefore);
                        GDALClose(hReDS);
                        if( hSrcDS ) GDALClose(hSrcDS);
                        CPLPopErrorHandler();
                        std::abort();
                    }
                    CPLFree(pszLabelReread);
                }
                GDALClose(hReDS);
            }
        }

        GDALClose(hSrcDS);
    }

    if( pszLabelBefore ) CPLFree(pszLabelBefore);
    if( pszLabelAfter )  CPLFree(pszLabelAfter);

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/out.lbl");
    // Also unlink any detached raster cube ISIS3 may have emitted.
    VSIUnlink("/vsimem/out.cub");
    VSIUnlink("/vsimem/test.tar");

    return 0;
}