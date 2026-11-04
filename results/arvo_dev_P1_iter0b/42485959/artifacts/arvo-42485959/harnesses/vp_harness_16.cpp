/******************************************************************************
 * Sibling-bug harness for the ISIS3 driver CPLJsonObject root cause.
 *
 * Root cause (observed): the ISIS3 driver's internal CPLJsonObject graph is
 * built/manipulated recursively (insert/add/operator[]/operator=/BuildLabel)
 * with large on-stack temporaries; deeply nested JSON-like PDS/ISIS3 labels
 * blow the (ASan fake) stack. The original PoC drove it through GDALOpen +
 * GDALTranslate. This harness keeps the SAME bytes-to-API mapping (a tar in
 * /vsimem whose "in" member is the dataset) but reaches the ISIS3 label
 * machinery through DIFFERENT entry points and a DIFFERENT call ordering:
 *   - open the ISIS3 label directly as a dataset and poke its metadata,
 *     which walks the parsed CPLJsonObject tree;
 *   - re-open / copy the dataset (CreateCopy to ISIS3) so BuildLabel() runs,
 *     which rebuilds the JSON object graph via insert/add/operator[].
 *
 * It also installs a metamorphic oracle: metadata read twice from the same
 * freshly-opened dataset must be identical (deterministic label parse). A
 * disagreement is reported as a tagged oracle so it fires where no sanitizer
 * does, catching a fix that merely perturbs the label walk.
 ****************************************************************************/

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
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *buf, size_t len);

int LLVMFuzzerInitialize(int* /*argc*/, char*** argv)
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

// Collect all metadata (default + known domains) into one string so we can
// compare two independent parses of the same dataset.
static std::string DumpMetadata(GDALDatasetH hDS)
{
    std::string out;
    if( hDS == NULL )
        return out;

    static const char* const apszDomains[] = {
        "", "json:ISIS3", "IMAGE_STRUCTURE", "SUBDATASETS", NULL
    };
    for( int i = 0; apszDomains[i] != NULL; ++i )
    {
        char** papszMD = GDALGetMetadata(hDS, apszDomains[i]);
        out += "[dom:";
        out += apszDomains[i];
        out += "]";
        if( papszMD != NULL )
        {
            for( int j = 0; papszMD[j] != NULL; ++j )
            {
                out += papszMD[j];
                out += "\n";
            }
        }
    }
    return out;
}

int LLVMFuzzerTestOneInput(const uint8_t *buf, size_t len)
{
    // Keep the reference harness's bytes-to-API mapping: the fuzzed input is a
    // FUZZER_FRIENDLY_ARCHIVE tar; its "in" member is the dataset.
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(buf)), len, FALSE );
    if( fp != NULL )
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    const char* pszInPath = "/vsitar//vsimem/test.tar/in";

    // ---- Entry point 1: open directly and walk the parsed label twice. ----
    // This drives the ISIS3 driver's CPLJsonObject tree (operator[], add,
    // insert) via metadata access on a path the generic translate target did
    // not exercise in this order.
    {
        GDALDatasetH hDS = GDALOpenEx(
            pszInPath, GDAL_OF_RASTER | GDAL_OF_READONLY,
            NULL, NULL, NULL );
        if( hDS != NULL )
        {
            std::string first = DumpMetadata(hDS);

            // Also touch per-band metadata, another walk of the object graph.
            int nBands = GDALGetRasterCount(hDS);
            for( int b = 1; b <= nBands && b <= 8; ++b )
            {
                GDALRasterBandH hBand = GDALGetRasterBand(hDS, b);
                if( hBand != NULL )
                {
                    (void)GDALGetRasterBandXSize(hBand);
                    (void)GDALGetMetadata(hBand, "");
                }
            }

            std::string second = DumpMetadata(hDS);
            GDALClose(hDS);

            // Metamorphic oracle: metadata read twice from the same open
            // dataset must be identical (deterministic parse of the label).
            if( first != second )
            {
                fprintf(stderr,
                    "[oracle:isis3-metadata-nondeterministic] "
                    "two reads of the same dataset's metadata disagreed "
                    "(%zu vs %zu bytes)\n",
                    first.size(), second.size());
                std::abort();
            }
        }
    }

    // ---- Entry point 2: re-parse via a second independent open and compare. --
    // An independent open+parse of the same bytes must yield the same label.
    {
        GDALDatasetH hA = GDALOpenEx(
            pszInPath, GDAL_OF_RASTER | GDAL_OF_READONLY, NULL, NULL, NULL );
        GDALDatasetH hB = GDALOpenEx(
            pszInPath, GDAL_OF_RASTER | GDAL_OF_READONLY, NULL, NULL, NULL );

        if( hA != NULL && hB != NULL )
        {
            std::string a = DumpMetadata(hA);
            std::string b = DumpMetadata(hB);
            if( a != b )
            {
                fprintf(stderr,
                    "[oracle:isis3-reparse-nondeterministic] "
                    "two independent parses of the same bytes disagreed "
                    "(%zu vs %zu bytes)\n",
                    a.size(), b.size());
                GDALClose(hA);
                GDALClose(hB);
                std::abort();
            }
        }
        if( hA != NULL ) GDALClose(hA);
        if( hB != NULL ) GDALClose(hB);
    }

    // ---- Entry point 3: CreateCopy into ISIS3, forcing BuildLabel(). --------
    // ISIS3Dataset::BuildLabel() rebuilds the CPLJsonObject graph via
    // insert/add/operator[]; this is the route-in the generic translate
    // target reaches only incidentally. Driving the write side exercises the
    // same object-construction root cause along a distinct stack.
    {
        GDALDatasetH hSrc = GDALOpenEx(
            pszInPath, GDAL_OF_RASTER | GDAL_OF_READONLY, NULL, NULL, NULL );
        if( hSrc != NULL )
        {
            // Only attempt the copy for modestly sized rasters so we exercise
            // label building, not gigapixel allocation.
            const int nX = GDALGetRasterXSize(hSrc);
            const int nY = GDALGetRasterYSize(hSrc);
            const int nB = GDALGetRasterCount(hSrc);
            const double area = (double)nX * (double)nY * (double)(nB > 0 ? nB : 1);

            if( nX > 0 && nY > 0 && nB > 0 && area < 1000000.0 )
            {
                GDALDriverH hDrv = GDALGetDriverByName("ISIS3");
                if( hDrv != NULL )
                {
                    GDALDatasetH hOut = GDALCreateCopy(
                        hDrv, "/vsimem/out.lbl", hSrc,
                        FALSE, NULL, NULL, NULL );
                    if( hOut != NULL )
                    {
                        // Walk the freshly built label graph.
                        (void)DumpMetadata(hOut);
                        GDALClose(hOut);
                    }
                    VSIUnlink("/vsimem/out.lbl");
                    VSIUnlink("/vsimem/out.cub");
                }
            }
            GDALClose(hSrc);
        }
    }

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/test.tar");
    return 0;
}