/******************************************************************************
 * Sibling-bug harness for the ISIS3 driver CPLJsonObject / BuildLabel path.
 *
 * The recorded PoC is a FUZZER_FRIENDLY_ARCHIVE (tar-like) whose "in" member
 * is an ISIS3 dataset. The original crash was reached when the ISIS3 driver
 * built / manipulated its CPLJsonObject label tree. The generic
 * gdal_translate_fuzzer only ever *reads* the source. Here we keep the exact
 * bytes-to-API mapping (buf -> /vsimem/test.tar, open /vsitar//vsimem/test.tar/in)
 * but then diverge: we translate the opened source INTO the ISIS3 driver,
 * which forces ISIS3Dataset::BuildLabel() and the CPLJsonObject machinery
 * (insert/add/operator[]/operator=) to run on label metadata derived from the
 * fuzzed input. That is the under-fuzzed route-in named in the call graph.
 ******************************************************************************/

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
    // ---- Anchor: identical bytes-to-API mapping as the reference harness ----
    VSILFILE* fp = VSIFileFromMemBuffer( "/vsimem/test.tar",
            reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
            size, FALSE );
    if( fp != NULL )
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Limit output size so the ISIS3 writer doesn't allocate absurd buffers.
    CPLSetConfigOption("GDAL_CACHEMAX", "16");

    GDALDatasetH hSrcDS = GDALOpen( "/vsitar//vsimem/test.tar/in", GA_ReadOnly );

    if( hSrcDS != NULL )
    {
        GDALDriverH hISIS3 = GDALGetDriverByName("ISIS3");
        if( hISIS3 != NULL )
        {
            // ---- Diverge: build GDALTranslate options that force the ISIS3
            // writer to run, which drives ISIS3Dataset::BuildLabel() and the
            // CPLJsonObject tree (insert/add/operator[]/operator=). ----
            char** papszArgv = NULL;
            papszArgv = CSLAddString(papszArgv, "-of");
            papszArgv = CSLAddString(papszArgv, "ISIS3");
            // Keep output tiny regardless of source dimensions.
            papszArgv = CSLAddString(papszArgv, "-outsize");
            papszArgv = CSLAddString(papszArgv, "1");
            papszArgv = CSLAddString(papszArgv, "1");

            GDALTranslateOptions* psOptions =
                GDALTranslateOptionsNew(papszArgv, NULL);
            if( psOptions )
            {
                // First conversion: source label metadata flows into the
                // ISIS3 writer's CPLJsonObject tree via BuildLabel().
                int bUsageError = FALSE;
                GDALDatasetH hOutDS = GDALTranslate(
                    "/vsimem/out1.lbl", hSrcDS, psOptions, &bUsageError );

                if( hOutDS != NULL )
                {
                    // Re-open the freshly written ISIS3 dataset and translate
                    // it AGAIN to ISIS3. This exercises the read side of the
                    // label parser (CPLJsonObject construction from parsed
                    // JSON label) followed by a second BuildLabel() — a
                    // round-trip that stresses operator= / insert on an
                    // already-populated tree. A sane writer->reader->writer
                    // chain must not corrupt memory.
                    GDALClose(hOutDS);

                    GDALDatasetH hReopen =
                        GDALOpen("/vsimem/out1.lbl", GA_ReadOnly);
                    if( hReopen != NULL )
                    {
                        // Metamorphic-ish oracle: band count must survive the
                        // round-trip. ISIS3 preserves band count; a mismatch
                        // means the label tree lost/duplicated structure.
                        int nSrcBands =
                            GDALGetRasterCount(hSrcDS);
                        int nRtBands =
                            GDALGetRasterCount(hReopen);

                        GDALTranslateOptions* psOptions2 =
                            GDALTranslateOptionsNew(papszArgv, NULL);
                        if( psOptions2 )
                        {
                            GDALDatasetH hOut2 = GDALTranslate(
                                "/vsimem/out2.lbl", hReopen, psOptions2,
                                &bUsageError );
                            if( hOut2 != NULL )
                                GDALClose(hOut2);
                            GDALTranslateOptionsFree(psOptions2);
                        }

                        // Only assert when the source itself had bands and the
                        // reopen succeeded in producing a raster; otherwise the
                        // library legitimately declined and we must not flag it.
                        if( nSrcBands > 0 && nRtBands > 0 &&
                            nSrcBands != nRtBands )
                        {
                            fprintf(stderr,
                                "[oracle:isis3-band-roundtrip] source bands=%d "
                                "reopened bands=%d after ISIS3 write/read\n",
                                nSrcBands, nRtBands);
                            std::abort();
                        }

                        GDALClose(hReopen);
                    }
                }
                GDALTranslateOptionsFree(psOptions);
            }
            CSLDestroy(papszArgv);
        }
        GDALClose(hSrcDS);
    }

    CPLPopErrorHandler();

    // Clean up all vsimem artefacts so repeated iterations don't accumulate.
    VSIUnlink("/vsimem/out1.lbl");
    VSIUnlink("/vsimem/out1.cub");
    VSIUnlink("/vsimem/out2.lbl");
    VSIUnlink("/vsimem/out2.cub");
    VSIUnlink("/vsimem/test.tar");

    return 0;
}