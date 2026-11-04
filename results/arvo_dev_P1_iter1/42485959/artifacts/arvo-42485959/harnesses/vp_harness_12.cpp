/******************************************************************************
 * Variant-analysis harness for the ISIS3 / CPLJsonObject root cause.
 *
 * Root cause (from the crash report): the ISIS3 driver's JSON label handling
 * (CPLJsonObject construction / BuildLabel) recurses / stacks objects without
 * bounding depth, overflowing the (fake) stack. The reported symptom is reached
 * through GDALOpen -> ISIS3 driver -> label parse / BuildLabel.
 *
 * This harness keeps the PoC bytes->API mapping of the reference target
 * (a FUZZER_FRIENDLY_ARCHIVE in /vsimem written verbatim), but diverges on the
 * call sequence: instead of GDALTranslate it exercises the ISIS3 label round
 * trip -- open the dataset, read its metadata (which forces label parse), then
 * CreateCopy through the ISIS3 driver (which invokes BuildLabel), then reopen
 * the copy and compare the metadata. This drives CPLJsonObject along the
 * operator[]/insert/add/operator= and BuildLabel routes that no existing
 * target reaches, and adds a metamorphic oracle on the label round-trip.
 ******************************************************************************/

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
    // Keep recursion / buffer growth bounded so we surface logic bugs rather
    // than pure resource exhaustion where possible.
    CPLSetConfigOption("GDAL_MAX_DATASET_POOL_SIZE", "16");
    GDALAllRegister();
    return 0;
}

// Collect the full metadata of a dataset into a stable, comparable string.
static CPLString DumpMeta(GDALDatasetH hDS)
{
    CPLString out;
    if( hDS == nullptr )
        return out;
    // Default domain
    char** papszMD = GDALGetMetadata(hDS, nullptr);
    for( char** p = papszMD; p && *p; ++p )
    {
        out += *p;
        out += '\n';
    }
    // ISIS3-specific JSON label domain, the one produced by BuildLabel.
    char** papszJson = GDALGetMetadata(hDS, "json:ISIS3");
    for( char** p = papszJson; p && *p; ++p )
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

    // --- same bytes->API mapping as the reference harness: whole buffer as a
    // FUZZER_FRIENDLY_ARCHIVE living in /vsimem, members accessed via /vsitar/.
    const char* osArchive = "/vsimem/variant.tar";
    VSILFILE* fp = VSIFileFromMemBuffer(
        osArchive,
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        static_cast<vsi_l_offset>(size), FALSE );
    if( fp )
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    const char* osMember = "/vsitar//vsimem/variant.tar/in";

    // ========================================================================
    // EXPLORE BEFORE ANCHOR.
    // 1) Explicitly route the ISIS3 label parser: open the member and read its
    //    metadata. This forces CPLJsonObject construction via the label parse
    //    path (operator[]/insert/add) *before* we touch the BuildLabel route
    //    that the original crash hits. On the fixed build these run fully.
    // ========================================================================
    GDALDatasetH hSrcDS = GDALOpenEx(
        osMember, GDAL_OF_RASTER | GDAL_OF_READONLY, nullptr, nullptr, nullptr);

    if( hSrcDS != nullptr )
    {
        // Force label parse / JSON object graph construction.
        CPLString osMeta1 = DumpMeta(hSrcDS);

        // Query driver so we exercise the ISIS3 identification path cleanly.
        GDALDriverH hDrv = GDALGetDatasetDriver(hSrcDS);
        const char* pszDrvName = hDrv ? GDALGetDriverShortName(hDrv) : "";

        // Only drive the CreateCopy / BuildLabel route for ISIS3 datasets --
        // that is where the root-cause object graph is rebuilt.
        bool bIsIsis3 = (pszDrvName && EQUAL(pszDrvName, "ISIS3"));

        // Bound output size, mirroring the reference harness intent.
        int nXSize = GDALGetRasterXSize(hSrcDS);
        int nYSize = GDALGetRasterYSize(hSrcDS);
        int nBands = GDALGetRasterCount(hSrcDS);
        double nPix = static_cast<double>(nXSize) * nYSize *
                      (nBands > 0 ? nBands : 1);

        if( bIsIsis3 && nPix > 0 && nPix < 1000000.0 && nXSize > 0 &&
            nYSize > 0 )
        {
            GDALDriverH hIsis3 = GDALGetDriverByName("ISIS3");
            if( hIsis3 != nullptr )
            {
                const char* osCopy = "/vsimem/variant_copy.lbl";

                // ================================================================
                // ANCHOR: CreateCopy invokes ISIS3Dataset::BuildLabel, which
                // rebuilds the CPLJsonObject graph (add/insert/operator[]/
                // operator=). This is a DIFFERENT entry path to the same
                // root-cause region than the original GDALTranslate/GDALOpen
                // crash -- the stack to the fault differs.
                // ================================================================
                char** papszCO = nullptr;
                GDALDatasetH hCopy = GDALCreateCopy(
                    hIsis3, osCopy, hSrcDS, FALSE, papszCO, nullptr, nullptr);
                CSLDestroy(papszCO);

                if( hCopy != nullptr )
                {
                    // The label we just built.
                    CPLString osMetaCopy = DumpMeta(hCopy);
                    GDALClose(hCopy);

                    // ----------------------------------------------------------
                    // METAMORPHIC ORACLE: reopen the copy and re-read the label.
                    // Writing then re-parsing an ISIS3 label must round-trip the
                    // JSON label domain: whatever BuildLabel wrote, re-parse must
                    // read back the same text. A divergence here is a label
                    // round-trip bug (lost / duplicated / reordered JSON keys)
                    // that no sanitizer would flag -- exactly the class a fix
                    // that only suppressed the overflow symptom could leave.
                    // ----------------------------------------------------------
                    GDALDatasetH hReopen = GDALOpenEx(
                        osCopy, GDAL_OF_RASTER | GDAL_OF_READONLY,
                        nullptr, nullptr, nullptr);
                    if( hReopen != nullptr )
                    {
                        CPLString osMetaReopen = DumpMeta(hReopen);

                        char** papszA = GDALGetMetadata(hCopy, "json:ISIS3");
                        (void)papszA;
                        char** papszWrit =
                            GDALGetMetadata(hReopen, "json:ISIS3");
                        char** papszSrc =
                            GDALGetMetadata(hSrcDS, "json:ISIS3");

                        // If the source presented a JSON label and the written
                        // copy produced one, the copy must also present it on
                        // reopen (idempotence of the ISIS3 label pipeline).
                        bool bSrcHasJson =
                            (papszSrc != nullptr && papszSrc[0] != nullptr);
                        bool bWritHasJson =
                            (papszWrit != nullptr && papszWrit[0] != nullptr);

                        if( bSrcHasJson && !bWritHasJson )
                        {
                            fprintf(stderr,
                                "[oracle:isis3-label-lost] source carried a "
                                "json:ISIS3 label but the ISIS3 CreateCopy "
                                "round-trip dropped it on reopen\n");
                            std::abort();
                        }

                        // Idempotence: re-reading the freshly written copy must
                        // match the label text that CreateCopy emitted.
                        if( !osMetaCopy.empty() && !osMetaReopen.empty() &&
                            bWritHasJson )
                        {
                            // Compare only the json:ISIS3 portion when both are
                            // present; a mismatch means write/parse disagree.
                            CPLString a, b;
                            for( char** p = GDALGetMetadata(hCopy, "json:ISIS3");
                                 p && *p; ++p ) { a += *p; a += '\n'; }
                            for( char** p = papszWrit; p && *p; ++p )
                            { b += *p; b += '\n'; }
                            if( !a.empty() && !b.empty() && a != b )
                            {
                                fprintf(stderr,
                                    "[oracle:isis3-label-mismatch] json:ISIS3 "
                                    "label differs between CreateCopy output "
                                    "and reparse of the written file\n");
                                std::abort();
                            }
                        }

                        GDALClose(hReopen);
                    }

                    VSIUnlink(osCopy);
                    // Also try the .cub companion that ISIS3 may emit.
                    VSIUnlink("/vsimem/variant_copy.cub");
                }
            }
        }

        GDALClose(hSrcDS);
    }

    CPLPopErrorHandler();

    VSIUnlink(osArchive);
    return 0;
}