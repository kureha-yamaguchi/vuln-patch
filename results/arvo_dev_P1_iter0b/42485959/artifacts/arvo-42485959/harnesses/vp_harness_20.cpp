/******************************************************************************
 * Sibling-bug harness for the ISIS3 / CPLJsonObject root cause.
 *
 * Root cause (from the crash report): the ISIS3 driver's label-building path
 * drives CPLJsonObject construction / insertion / assignment with deeply
 * nested or self-referential JSON-like label structures. The reported crash is
 * a deep-recursion / stack-exhaustion flavoured ASan fake-stack overflow that
 * surfaces inside CPLJsonObject's default constructor while recursion descends
 * through operator[], insert(), add() and BuildLabel().
 *
 * The original set already walked:  GDALTranslate -> GDALOpen(ISIS3) crash.
 * To add NEW evidence we:
 *   - keep the EXACT bytes->API mapping of the reference harness (a /vsimem
 *     tar, member "in" opened as a dataset) so the recorded PoC remains a
 *     valid seed, BUT
 *   - diverge on the call sequence: instead of GDALTranslate we drive the
 *     *creation / copy* path of the ISIS3 driver (CreateCopy to an ISIS3
 *     output) which is what actually invokes ISIS3Dataset::BuildLabel() and
 *     the CPLJsonObject insert/operator[]/operator= route-ins that no existing
 *     target reaches. This produces a different stack to the same region.
 *   - add a metamorphic / invariant oracle around ISIS3 round-tripping of the
 *     label metadata that fires where no sanitizer does.
 *
 * No PoC bytes are hard-coded. Everything comes from (data,size).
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

extern "C" int LLVMFuzzerInitialize(int* argc, char*** argv);
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerInitialize(int* /*argc*/, char*** argv)
{
    const char* exe_path = (*argv)[0];
    CPLSetConfigOption("GDAL_DATA", CPLGetPath(exe_path));
    CPLSetConfigOption("CPL_TMPDIR", "/tmp");
    CPLSetConfigOption("DISABLE_OPEN_REAL_NETCDF_FILES", "YES");
    CPLSetConfigOption("GDAL_PDF_RENDERING_OPTIONS", "RASTER,VECTOR");
    CPLSetConfigOption("GDAL_WMS_ABORT_CURL_REQUEST", "YES");
    // Keep output rasters small.
    CPLSetConfigOption("GDAL_CACHEMAX", "1000000");
    GDALAllRegister();
    return 0;
}

// Count the maximum nesting depth of brace/bracket groups appearing in the
// raw label text.  For ANY correct label parser the depth the driver is
// willing to represent must be finite and bounded; we use this only to guard
// the oracle below so we don't fault on inputs the library legitimately
// rejected.
static size_t MaxBraceDepth(const char* s, size_t n)
{
    size_t depth = 0, maxd = 0;
    for (size_t i = 0; i < n; ++i)
    {
        if (s[i] == '{' || s[i] == '(')
        {
            ++depth;
            if (depth > maxd) maxd = depth;
        }
        else if (s[i] == '}' || s[i] == ')')
        {
            if (depth) --depth;
        }
    }
    return maxd;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // Same bytes->API mapping as the reference harness: wrap the raw input in
    // a /vsimem buffer treated as a tar, then open the "in" member.
    const char* tarName = "/vsimem/sibling.tar";

    VSILFILE* fp = VSIFileFromMemBuffer(
        tarName,
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        static_cast<vsi_l_offset>(size), FALSE);
    if (fp)
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hSrcDS = GDALOpen("/vsitar//vsimem/sibling.tar/in", GA_ReadOnly);

    if (hSrcDS != NULL)
    {
        GDALDataset* poSrcDS = reinterpret_cast<GDALDataset*>(hSrcDS);

        // Bound the raster so a CreateCopy cannot blow memory/time.
        const int nBands = poSrcDS->GetRasterCount();
        const int nX     = poSrcDS->GetRasterXSize();
        const int nY     = poSrcDS->GetRasterYSize();

        const bool bSizeOK =
            nBands > 0 && nBands <= 5 &&
            nX > 0 && nX <= 256 &&
            nY > 0 && nY <= 256;

        if (bSizeOK)
        {
            // Drive the ISIS3 *writer* path: CreateCopy to an ISIS3 output.
            // This is what calls ISIS3Dataset::BuildLabel(), which in turn
            // walks CPLJsonObject::operator[] / insert / add / operator= over
            // the (attacker-controlled) source label metadata -- the exact
            // route-in functions that no existing target reaches.
            GDALDriverH hISIS3 = GDALGetDriverByName("ISIS3");
            if (hISIS3 != NULL)
            {
                const char* outName = "/vsimem/sibling_out.lbl";

                char** papszCO = NULL;
                // Keep labels inline so BuildLabel runs on the in-memory tree.
                papszCO = CSLAddString(papszCO, "DATA_LOCATION=LABEL");

                GDALDatasetH hOut = GDALCreateCopy(
                    hISIS3, outName, hSrcDS,
                    FALSE /*bStrict*/, papszCO,
                    NULL /*pfnProgress*/, NULL /*pProgressData*/);

                CSLDestroy(papszCO);

                if (hOut != NULL)
                {
                    // ---- Metamorphic / invariant oracle -----------------
                    // Round-trip invariant: reopening the ISIS3 output we just
                    // wrote must again be an ISIS3 dataset with the SAME core
                    // geometry (bands / width / height). A writer that corrupts
                    // or truncates the label (e.g. because BuildLabel mangled a
                    // deeply nested CPLJsonObject) would silently produce a
                    // dataset that no sanitizer flags but that disagrees here.
                    GDALDataset* poOut = reinterpret_cast<GDALDataset*>(hOut);

                    const int outBands = poOut->GetRasterCount();
                    const int outX     = poOut->GetRasterXSize();
                    const int outY     = poOut->GetRasterYSize();

                    GDALClose(hOut);

                    GDALDatasetH hReopen = GDALOpen(outName, GA_ReadOnly);
                    if (hReopen != NULL)
                    {
                        GDALDataset* poRe =
                            reinterpret_cast<GDALDataset*>(hReopen);

                        const int reBands = poRe->GetRasterCount();
                        const int reX     = poRe->GetRasterXSize();
                        const int reY     = poRe->GetRasterYSize();

                        // Guard: only assert when the source label nesting is
                        // shallow enough that any correct implementation must
                        // have preserved it; this avoids false positives on
                        // pathological inputs the driver intentionally refuses.
                        char** papszSrcMD = poSrcDS->GetMetadata("json:ISIS3");
                        size_t depth = 0;
                        if (papszSrcMD && papszSrcMD[0])
                        {
                            depth = MaxBraceDepth(papszSrcMD[0],
                                                  strlen(papszSrcMD[0]));
                        }

                        if (depth < 32)
                        {
                            if (reBands != outBands ||
                                reX != outX ||
                                reY != outY)
                            {
                                fprintf(stderr,
                                    "[oracle:isis3-label-roundtrip] "
                                    "geometry changed across CreateCopy/reopen: "
                                    "wrote (%d,%d,%d) reread (%d,%d,%d)\n",
                                    outBands, outX, outY,
                                    reBands, reX, reY);
                                std::abort();
                            }
                        }

                        GDALClose(hReopen);
                    }
                    // -----------------------------------------------------
                }

                VSIUnlink(outName);
                // ISIS3 may emit a detached .cub as well.
                VSIUnlink("/vsimem/sibling_out.cub");
            }
        }

        GDALClose(hSrcDS);
    }

    CPLPopErrorHandler();

    VSIUnlink(tarName);

    return 0;
}