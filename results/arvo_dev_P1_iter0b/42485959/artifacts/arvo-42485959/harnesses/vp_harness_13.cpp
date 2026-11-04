/******************************************************************************
 * Sibling-bug harness for the ISIS3 / CPLJsonObject root cause in GDAL.
 *
 * Root cause (from the crash report): the ISIS3 driver carries a recursive /
 * deeply-nested JSON-like label object (CPLJsonObject) that is built and copied
 * while a translation/roundtrip is performed.  The reported fault is a stack
 * blow-out (ASan fake-stack overflow) reached through CPLJsonObject's
 * constructor / BuildLabel path when the driver writes out a label.
 *
 * The already-covered path drives the generic gdal_translate flow and re-finds
 * the recorded stack-size assert.  Here we keep the EXACT bytes-to-API mapping
 * of the reference harness (tar in /vsimem, cmd.txt for args, "in" as source)
 * but we DIVERGE by:
 *   - forcing the output format to ISIS3 so GDALTranslate exercises
 *     ISIS3Dataset::BuildLabel() -> CPLJsonObject::insert/add/operator[]
 *     (the uncovered route-in frames) rather than the generic default path;
 *   - re-opening the produced ISIS3 file and translating it AGAIN
 *     (re-entrant / repeated use of the label-building region), so the stack
 *     to any fault differs from the original single-pass path;
 *   - adding a tagged [oracle] metamorphic check: a lossless ISIS3->ISIS3
 *     roundtrip of raster geometry must preserve band count and dimensions.
 *     No sanitizer checks that; a label-building bug that silently drops or
 *     corrupts metadata without crashing is caught here.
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

extern "C" int LLVMFuzzerInitialize(int* /*argc*/, char*** argv)
{
    if (argv && *argv && (*argv)[0])
    {
        const char* exe_path = (*argv)[0];
        CPLSetConfigOption("GDAL_DATA", CPLGetPath(exe_path));
    }
    CPLSetConfigOption("CPL_TMPDIR", "/tmp");
    CPLSetConfigOption("DISABLE_OPEN_REAL_NETCDF_FILES", "YES");
    CPLSetConfigOption("GDAL_PDF_RENDERING_OPTIONS", "RASTER,VECTOR");
    CPLSetConfigOption("GDAL_WMS_ABORT_CURL_REQUEST", "YES");
    GDALAllRegister();
    return 0;
}

// Build the translate options.  We honour cmd.txt (same mapping as the
// reference harness) but we always append an ISIS3 output format + size limit,
// so that the ISIS3 label-building code (BuildLabel / CPLJsonObject) is
// exercised regardless of what the fuzzed cmd.txt asks for.
static GDALTranslateOptions* MakeOptions(const char* tarPath,
                                         bool forceISIS3)
{
    char** papszArgv = NULL;
    papszArgv = CSLAddString(papszArgv, "-limit_outsize");
    papszArgv = CSLAddString(papszArgv, "1000000");
    if (forceISIS3)
    {
        papszArgv = CSLAddString(papszArgv, "-of");
        papszArgv = CSLAddString(papszArgv, "ISIS3");
    }

    CPLString osCmd;
    osCmd.Printf("/vsitar/%s/cmd.txt", tarPath);
    VSILFILE* fp = VSIFOpenL(osCmd.c_str(), "rb");
    if (fp != NULL)
    {
        const char* pszLine = NULL;
        int nLines = 0;
        while ((pszLine = CPLReadLineL(fp)) != NULL && nLines < 100)
        {
            nLines++;
            if (EQUAL(pszLine, "-limit_outsize"))
                continue;
            // When we force ISIS3 output, ignore any -of the user supplied so
            // our chosen format wins and we reach BuildLabel deterministically.
            if (forceISIS3 && EQUAL(pszLine, "-of"))
            {
                // skip this token and the next (the format name)
                CPLReadLineL(fp);
                continue;
            }
            papszArgv = CSLAddString(papszArgv, pszLine);
        }
        VSIFCloseL(fp);
    }

    GDALTranslateOptions* psOptions =
        GDALTranslateOptionsNew(papszArgv, NULL);
    CSLDestroy(papszArgv);
    return psOptions;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *buf, size_t len)
{
    // Keep the reference harness's bytes->API mapping EXACTLY: the whole input
    // is a FUZZER_FRIENDLY tar placed into /vsimem.
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(buf)), len, FALSE);
    if (fp != NULL)
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    const char* srcPath = "/vsitar//vsimem/test.tar/in";

    // ---- Pass 1: translate the source INTO ISIS3 ------------------------
    // This drives ISIS3Dataset::BuildLabel() and thus the CPLJsonObject
    // route-in functions (insert/add/operator[]) on the create side, which the
    // generic default-format path in the reference harness does not reach.
    const char* out1 = "/vsimem/out1.lbl";

    int nBandsSrc = 0, nXSrc = 0, nYSrc = 0;
    bool haveSrcGeom = false;

    GDALTranslateOptions* psOptions1 = MakeOptions("//vsimem/test.tar", true);
    if (psOptions1)
    {
        GDALDatasetH hSrcDS = GDALOpen(srcPath, GA_ReadOnly);
        if (hSrcDS != NULL)
        {
            GDALDataset* poSrc = reinterpret_cast<GDALDataset*>(hSrcDS);
            nBandsSrc = poSrc->GetRasterCount();
            nXSrc = poSrc->GetRasterXSize();
            nYSrc = poSrc->GetRasterYSize();
            haveSrcGeom = true;

            int bUsageError = FALSE;
            GDALDatasetH hOutDS = GDALTranslate(out1, hSrcDS,
                                                psOptions1, &bUsageError);
            if (hOutDS != NULL)
            {
                // ---- Pass 2: re-open the ISIS3 we just wrote and translate
                // it to ISIS3 AGAIN.  This re-enters BuildLabel on a label
                // object that was itself produced by BuildLabel, giving a
                // different (deeper / re-entrant) call stack into the same
                // region than the original single-pass PoC path.
                GDALClose(hOutDS);

                GDALDatasetH hReopen = GDALOpen(out1, GA_ReadOnly);
                if (hReopen != NULL)
                {
                    int nBandsMid = 0, nXMid = 0, nYMid = 0;
                    {
                        GDALDataset* poMid =
                            reinterpret_cast<GDALDataset*>(hReopen);
                        nBandsMid = poMid->GetRasterCount();
                        nXMid = poMid->GetRasterXSize();
                        nYMid = poMid->GetRasterYSize();
                    }

                    // [oracle:isis3-roundtrip-geometry]
                    // A lossless ISIS3 -> ISIS3 translate must preserve the
                    // raster geometry (band count, width, height).  No
                    // sanitizer checks this; a label-building bug that silently
                    // mangles dimension/band metadata would slip past ASan but
                    // is a genuine correctness violation.
                    if (haveSrcGeom && nBandsSrc > 0 &&
                        nXSrc > 0 && nYSrc > 0 &&
                        nXMid > 0 && nYMid > 0 && nBandsMid > 0)
                    {
                        if (nBandsMid != nBandsSrc ||
                            nXMid != nXSrc ||
                            nYMid != nYSrc)
                        {
                            fprintf(stderr,
                                "[oracle:isis3-roundtrip-geometry] "
                                "ISIS3 roundtrip changed geometry: "
                                "src(%dx%d,%db) != mid(%dx%d,%db)\n",
                                nXSrc, nYSrc, nBandsSrc,
                                nXMid, nYMid, nBandsMid);
                            std::abort();
                        }
                    }

                    const char* out2 = "/vsimem/out2.lbl";
                    GDALTranslateOptions* psOptions2 =
                        MakeOptions("//vsimem/test.tar", true);
                    if (psOptions2)
                    {
                        int bUsageError2 = FALSE;
                        GDALDatasetH hOut2 = GDALTranslate(
                            out2, hReopen, psOptions2, &bUsageError2);
                        if (hOut2 != NULL)
                        {
                            int nBandsEnd = 0, nXEnd = 0, nYEnd = 0;
                            {
                                GDALDataset* poEnd =
                                    reinterpret_cast<GDALDataset*>(hOut2);
                                nBandsEnd = poEnd->GetRasterCount();
                                nXEnd = poEnd->GetRasterXSize();
                                nYEnd = poEnd->GetRasterYSize();
                            }

                            // [oracle:isis3-idempotent-geometry]
                            // Second roundtrip must be idempotent on geometry.
                            if (nBandsMid > 0 && nXMid > 0 && nYMid > 0 &&
                                nBandsEnd > 0 && nXEnd > 0 && nYEnd > 0)
                            {
                                if (nBandsEnd != nBandsMid ||
                                    nXEnd != nXMid ||
                                    nYEnd != nYMid)
                                {
                                    fprintf(stderr,
                                        "[oracle:isis3-idempotent-geometry] "
                                        "second ISIS3 roundtrip not "
                                        "idempotent: mid(%dx%d,%db) != "
                                        "end(%dx%d,%db)\n",
                                        nXMid, nYMid, nBandsMid,
                                        nXEnd, nYEnd, nBandsEnd);
                                    std::abort();
                                }
                            }
                            GDALClose(hOut2);
                        }
                        GDALTranslateOptionsFree(psOptions2);
                    }
                    GDALClose(hReopen);
                    VSIUnlink(out2);
                }
            }
            GDALClose(hSrcDS);
        }
        GDALTranslateOptionsFree(psOptions1);
    }

    VSIUnlink(out1);
    VSIUnlink("/vsimem/out1.lbl.aux.xml");

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/test.tar");
    return 0;
}