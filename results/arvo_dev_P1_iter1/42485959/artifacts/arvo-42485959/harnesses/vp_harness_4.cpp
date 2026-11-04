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

// Grab basic raster properties through the C++ API so we can compare two
// opens of the same source for structural consistency.
struct RasterProfile
{
    bool valid;
    int nBands;
    int nX;
    int nY;
    GDALDataType eDT0;
    RasterProfile() : valid(false), nBands(0), nX(0), nY(0), eDT0(GDT_Unknown) {}
};

static RasterProfile profileOf(GDALDatasetH hDS)
{
    RasterProfile p;
    if( hDS == nullptr )
        return p;
    GDALDataset* poDS = reinterpret_cast<GDALDataset*>(hDS);
    p.valid = true;
    p.nBands = poDS->GetRasterCount();
    p.nX = poDS->GetRasterXSize();
    p.nY = poDS->GetRasterYSize();
    if( p.nBands > 0 )
    {
        GDALRasterBand* poBand = poDS->GetRasterBand(1);
        if( poBand )
            p.eDT0 = poBand->GetRasterDataType();
    }
    return p;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // Same bytes->API mapping as the reference harness: the whole buffer is a
    // FUZZER_FRIENDLY_ARCHIVE tar living in /vsimem, with "in" as the raster.
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)), size, FALSE );
    if( fp )
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    const char* pszSrc = "/vsitar//vsimem/test.tar/in";

    // ---- EXPLORE BEFORE ANCHOR ----
    // (1) First open: drive the ISIS3 open/label-parse path. For an ISIS3
    //     label this already instantiates CPLJsonObject chains and operator[]
    //     during metadata parsing.
    GDALDatasetH hSrcDS1 = GDALOpenEx(
        pszSrc, GDAL_OF_RASTER | GDAL_OF_READONLY,
        nullptr, nullptr, nullptr );
    RasterProfile prof1 = profileOf(hSrcDS1);

    // (2) Second independent open of the same source: used for a metamorphic
    //     "same input -> same structure" oracle. This also re-walks the JSON
    //     object construction independently (operator=, add, insert copies).
    GDALDatasetH hSrcDS2 = GDALOpenEx(
        pszSrc, GDAL_OF_RASTER | GDAL_OF_READONLY,
        nullptr, nullptr, nullptr );
    RasterProfile prof2 = profileOf(hSrcDS2);

    // Oracle: two reads of the identical byte stream must describe the same
    // raster geometry. A correct parser is deterministic here regardless of
    // how the label JSON is built. A divergence means the JSON/label state
    // leaked between constructions (the region under test), which no
    // sanitizer flags.
    if( prof1.valid && prof2.valid )
    {
        if( prof1.nBands != prof2.nBands ||
            prof1.nX != prof2.nX ||
            prof1.nY != prof2.nY ||
            prof1.eDT0 != prof2.eDT0 )
        {
            fprintf(stderr,
                "[oracle:isis3-open-nondeterministic] "
                "two opens of identical bytes disagreed: "
                "(%d,%d,%d,%d) vs (%d,%d,%d,%d)\n",
                prof1.nBands, prof1.nX, prof1.nY, (int)prof1.eDT0,
                prof2.nBands, prof2.nX, prof2.nY, (int)prof2.eDT0);
            CPLPopErrorHandler();
            std::abort();
        }
    }

    if( hSrcDS2 )
        GDALClose(hSrcDS2);

    // ---- ANCHOR (divergent path) ----
    // Instead of a plain translate, drive the ISIS3 *creation* path. This is
    // what calls ISIS3Dataset::BuildLabel(), which assembles CPLJsonObject
    // trees via add()/insert()/operator[]/operator= -- the route-in functions
    // that the generic translate harness never exercises. We convert the
    // decoded source into ISIS3 in /vsimem.
    if( hSrcDS1 != nullptr && prof1.valid &&
        prof1.nX > 0 && prof1.nY > 0 && prof1.nBands > 0 &&
        // keep output small so we do not time out / OOM
        (double)prof1.nX * prof1.nY * prof1.nBands < 4.0e6 )
    {
        char** papszArgv = nullptr;
        papszArgv = CSLAddString(papszArgv, "-of");
        papszArgv = CSLAddString(papszArgv, "ISIS3");
        papszArgv = CSLAddString(papszArgv, "-limit_outsize");
        papszArgv = CSLAddString(papszArgv, "1000000");

        GDALTranslateOptions* psOptions =
            GDALTranslateOptionsNew(papszArgv, nullptr);
        if( psOptions )
        {
            int bUsageError = FALSE;
            GDALDatasetH hOutDS = GDALTranslate(
                "/vsimem/out.lbl", hSrcDS1, psOptions, &bUsageError );

            if( hOutDS != nullptr )
            {
                RasterProfile profOut = profileOf(hOutDS);

                // Oracle: ISIS3 creation must preserve raster geometry.
                // BuildLabel() writes the Core/Dimensions entries from these
                // values; if the written label describes a different shape
                // than the source, the JSON object assembly dropped/overwrote
                // a key.
                if( profOut.valid &&
                    (profOut.nX != prof1.nX ||
                     profOut.nY != prof1.nY ||
                     profOut.nBands != prof1.nBands) )
                {
                    fprintf(stderr,
                        "[oracle:isis3-buildlabel-geometry] "
                        "created ISIS3 geometry diverged from source: "
                        "src(%d,%d,%d) out(%d,%d,%d)\n",
                        prof1.nX, prof1.nY, prof1.nBands,
                        profOut.nX, profOut.nY, profOut.nBands);
                    GDALClose(hOutDS);
                    GDALTranslateOptionsFree(psOptions);
                    CSLDestroy(papszArgv);
                    if( hSrcDS1 ) GDALClose(hSrcDS1);
                    CPLPopErrorHandler();
                    std::abort();
                }

                GDALClose(hOutDS);

                // Re-open the freshly written ISIS3 label: this walks the
                // label parser over output BuildLabel() just produced,
                // re-entering the CPLJsonObject construction/copy machinery
                // along a different data provenance.
                GDALDatasetH hReopen = GDALOpenEx(
                    "/vsimem/out.lbl", GDAL_OF_RASTER | GDAL_OF_READONLY,
                    nullptr, nullptr, nullptr );
                if( hReopen )
                {
                    RasterProfile profR = profileOf(hReopen);

                    // Oracle: write-then-read round trip must agree on shape.
                    if( profR.valid && profOut.valid &&
                        (profR.nX != profOut.nX ||
                         profR.nY != profOut.nY ||
                         profR.nBands != profOut.nBands) )
                    {
                        fprintf(stderr,
                            "[oracle:isis3-roundtrip-geometry] "
                            "write/read round trip disagreed: "
                            "wrote(%d,%d,%d) read(%d,%d,%d)\n",
                            profOut.nX, profOut.nY, profOut.nBands,
                            profR.nX, profR.nY, profR.nBands);
                        GDALClose(hReopen);
                        GDALTranslateOptionsFree(psOptions);
                        CSLDestroy(papszArgv);
                        if( hSrcDS1 ) GDALClose(hSrcDS1);
                        CPLPopErrorHandler();
                        std::abort();
                    }
                    GDALClose(hReopen);
                }
            }

            GDALTranslateOptionsFree(psOptions);
        }
        CSLDestroy(papszArgv);
    }

    if( hSrcDS1 != nullptr )
        GDALClose(hSrcDS1);

    CPLPopErrorHandler();

    // Clean up /vsimem so repeated iterations don't accumulate state.
    VSIUnlink("/vsimem/out.lbl");
    VSIUnlink("/vsimem/out.cub");
    VSIUnlink("/vsimem/test.tar");

    return 0;
}