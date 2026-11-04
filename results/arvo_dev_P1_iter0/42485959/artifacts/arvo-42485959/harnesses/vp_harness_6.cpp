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

// Helper: open the "in" member of the tar through the ISIS3-relevant path and
// capture a small descriptor of its geometry so we can compare two independent
// opens of the SAME bytes (metamorphic self-consistency).
struct Descriptor
{
    bool opened;
    int  bands;
    int  xsize;
    int  ysize;
    int  dtype;      // GDALDataType of band 1 (or -1)
    char driver[64];
};

static void probe(const char* path, Descriptor* d)
{
    memset(d, 0, sizeof(*d));
    d->opened = false;
    d->dtype = -1;

    GDALDatasetH hDS = GDALOpen(path, GA_ReadOnly);
    if( hDS == nullptr )
        return;

    d->opened = true;

    GDALDriverH hDrv = GDALGetDatasetDriver(hDS);
    if( hDrv != nullptr )
    {
        const char* pszName = GDALGetDriverShortName(hDrv);
        if( pszName != nullptr )
        {
            strncpy(d->driver, pszName, sizeof(d->driver) - 1);
            d->driver[sizeof(d->driver) - 1] = '\0';
        }
    }

    d->bands = GDALGetRasterCount(hDS);
    d->xsize = GDALGetRasterXSize(hDS);
    d->ysize = GDALGetRasterYSize(hDS);

    if( d->bands > 0 )
    {
        GDALRasterBandH hB = GDALGetRasterBand(hDS, 1);
        if( hB != nullptr )
            d->dtype = static_cast<int>(GDALGetRasterDataType(hB));

        // Touch metadata / projection to drive deeper parsing of the label,
        // which in the ISIS3 driver walks the CPLJsonObject structures.
        (void)GDALGetProjectionRef(hDS);
        char** md = GDALGetMetadata(hDS, nullptr);
        (void)md;
        char** mdJson = GDALGetMetadata(hDS, "json:ISIS3");
        (void)mdJson;
    }

    GDALClose(hDS);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // Keep the reference harness's exact bytes-to-API mapping: the raw buffer
    // becomes the in-memory tar, with the ISIS3-bearing member named "in".
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        size, FALSE);
    if( fp != nullptr )
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    const char* kInPath = "/vsitar//vsimem/test.tar/in";

    // --- Sibling entry path #1 ---------------------------------------------
    // Instead of running GDALTranslate (the original crash path), we open the
    // dataset directly through GDALOpen. This drives the ISIS3 label parser
    // and the CPLJsonObject constructor/insert/add machinery along a stack
    // that does NOT pass through GDALTranslateOptions / the translate pipeline.
    Descriptor d1;
    probe(kInPath, &d1);

    // --- Sibling entry path #2 (re-entrant open) ---------------------------
    // Open the SAME bytes a second, independent time. A correct driver must
    // report identical immutable geometry for identical bytes regardless of
    // internal cache / open-count state. This re-exercises the JSON object
    // construction paths (operator[], add, insert, operator=) a second time.
    Descriptor d2;
    probe(kInPath, &d2);

    // --- Metamorphic / consistency oracle ----------------------------------
    // Only compare when BOTH opens succeeded (guard inputs the library
    // rejected, so we never report a false positive on invalid data).
    if( d1.opened && d2.opened )
    {
        if( d1.bands != d2.bands )
        {
            fprintf(stderr,
                "[oracle:isis3-nondeterministic-bandcount] "
                "open1 bands=%d open2 bands=%d for identical bytes\n",
                d1.bands, d2.bands);
            std::abort();
        }
        if( d1.xsize != d2.xsize || d1.ysize != d2.ysize )
        {
            fprintf(stderr,
                "[oracle:isis3-nondeterministic-geometry] "
                "open1=%dx%d open2=%dx%d for identical bytes\n",
                d1.xsize, d1.ysize, d2.xsize, d2.ysize);
            std::abort();
        }
        if( d1.dtype != d2.dtype )
        {
            fprintf(stderr,
                "[oracle:isis3-nondeterministic-dtype] "
                "open1 dtype=%d open2 dtype=%d for identical bytes\n",
                d1.dtype, d2.dtype);
            std::abort();
        }
        if( strcmp(d1.driver, d2.driver) != 0 )
        {
            fprintf(stderr,
                "[oracle:isis3-nondeterministic-driver] "
                "open1 driver=%s open2 driver=%s for identical bytes\n",
                d1.driver, d2.driver);
            std::abort();
        }

        // Structural sanity: a dataset reporting bands must report a
        // non-negative, self-consistent raster size. Any correct driver
        // upholds this; a label parser that fabricates a band count from a
        // malformed JSON object without validating NL/NS/NB would violate it.
        if( d1.bands > 0 && (d1.xsize < 0 || d1.ysize < 0) )
        {
            fprintf(stderr,
                "[oracle:isis3-negative-dimensions] "
                "bands=%d but size=%dx%d\n",
                d1.bands, d1.xsize, d1.ysize);
            std::abort();
        }
    }

    // --- Sibling path #3: force ISIS3 driver specifically ------------------
    // Try opening restricting to the ISIS3 driver, so the exact file-format
    // detection + label build code (ISIS3Dataset::BuildLabel region) is
    // exercised even if generic probing picked a different driver above.
    {
        const char* const apszAllowed[] = { "ISIS3", nullptr };
        GDALDatasetH hDS = GDALOpenEx(
            kInPath, GDAL_OF_RASTER | GDAL_OF_READONLY,
            apszAllowed, nullptr, nullptr);
        if( hDS != nullptr )
        {
            // Touch the JSON label metadata domain explicitly; this is the
            // CPLJsonObject-heavy path in the ISIS3 driver.
            (void)GDALGetMetadata(hDS, "json:ISIS3");
            (void)GDALGetMetadataItem(hDS, "IsisCube", nullptr);
            GDALClose(hDS);
        }
    }

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/test.tar");

    return 0;
}