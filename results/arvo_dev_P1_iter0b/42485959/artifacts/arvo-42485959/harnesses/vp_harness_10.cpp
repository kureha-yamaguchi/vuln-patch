/******************************************************************************
 * Sibling-bug harness for the ISIS3 driver CPLJsonObject region.
 *
 * Root cause (from the crash report): the ISIS3 driver's static/global
 * CPLJsonObject machinery is driven while parsing ISIS3 ("in") datasets.
 * The original path reaches CPLJsonObject::CPLJsonObject via the generic
 * GDALTranslate flow. Here we DO NOT use GDALTranslate. Instead we:
 *   1) keep the exact PoC bytes->vsimem/tar mapping (so the seed is valid),
 *   2) drive the SAME parsed ISIS3 state through a DIFFERENT call sequence:
 *      open, enumerate every band / metadata domain, and -- crucially --
 *      re-open the dataset in UPDATE mode and call SetMetadata / FlushCache,
 *      which routes into ISIS3Dataset::BuildLabel() and the CPLJsonObject
 *      insert/operator[]/operator= code paths that the translate flow never
 *      exercises.
 *   3) add an [oracle] metamorphic check: GetRasterCount/XSize/YSize must be
 *      stable across two independent opens of the same immutable input.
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

// Exercise all read-side accessors on a dataset, pulling metadata through
// every domain -- this drags the ISIS3 label/CPLJsonObject accessors into
// play via GetMetadata / GetMetadataItem.
static void ExerciseRead(GDALDatasetH hDS)
{
    if( hDS == nullptr )
        return;

    GDALDataset* poDS = reinterpret_cast<GDALDataset*>(hDS);

    // top-level metadata, default + a few named domains
    const char* apszDomains[] = { nullptr, "", "json:ISIS3", "IMAGE_STRUCTURE",
                                  "SUBDATASETS", "DERIVED_SUBDATASETS" };
    for( size_t i = 0; i < sizeof(apszDomains)/sizeof(apszDomains[0]); ++i )
    {
        char** papszMD = poDS->GetMetadata(apszDomains[i]);
        if( papszMD )
        {
            for( char** p = papszMD; *p && (p - papszMD) < 200; ++p )
            {
                /* touch each item */
            }
        }
    }

    (void)poDS->GetProjectionRef();
    double adfGeoTransform[6];
    poDS->GetGeoTransform(adfGeoTransform);

    int nBands = poDS->GetRasterCount();
    if( nBands > 50 ) nBands = 50;
    for( int b = 1; b <= nBands; ++b )
    {
        GDALRasterBand* poBand = poDS->GetRasterBand(b);
        if( !poBand ) continue;
        poBand->GetMetadata(nullptr);
        poBand->GetMetadataItem("Offset");
        int bGotMin = FALSE, bGotMax = FALSE;
        (void)poBand->GetMinimum(&bGotMin);
        (void)poBand->GetMaximum(&bGotMax);
        (void)poBand->GetNoDataValue(nullptr);
        (void)poBand->GetUnitType();
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *buf, size_t len)
{
    // Same bytes->API mapping as the reference harness: the raw input is a
    // FUZZER_FRIENDLY_ARCHIVE / tar placed in vsimem, parsed as /vsitar/.../in
    VSILFILE* fp = VSIFileFromMemBuffer( "/vsimem/test.tar",
            reinterpret_cast<GByte*>(const_cast<uint8_t*>(buf)), len, FALSE );
    if( fp )
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    const char* pszInPath = "/vsitar//vsimem/test.tar/in";

    // --- Pass 1: read-only open, exercise all accessors. ---
    int nCount1 = -1, nX1 = -1, nY1 = -1;
    GDALDatasetH hDS1 = GDALOpenEx( pszInPath, GDAL_OF_RASTER | GDAL_OF_READONLY,
                                    nullptr, nullptr, nullptr );
    if( hDS1 )
    {
        GDALDataset* poDS1 = reinterpret_cast<GDALDataset*>(hDS1);
        nCount1 = poDS1->GetRasterCount();
        nX1 = poDS1->GetRasterXSize();
        nY1 = poDS1->GetRasterYSize();
        ExerciseRead(hDS1);
    }

    // --- Pass 2: second independent read-only open for the oracle. ---
    int nCount2 = -1, nX2 = -1, nY2 = -1;
    GDALDatasetH hDS2 = GDALOpenEx( pszInPath, GDAL_OF_RASTER | GDAL_OF_READONLY,
                                    nullptr, nullptr, nullptr );
    if( hDS2 )
    {
        GDALDataset* poDS2 = reinterpret_cast<GDALDataset*>(hDS2);
        nCount2 = poDS2->GetRasterCount();
        nX2 = poDS2->GetRasterXSize();
        nY2 = poDS2->GetRasterYSize();
    }

    // Oracle: two independent opens of the same immutable byte buffer must
    // agree on basic geometry. Any correct driver is deterministic here.
    if( hDS1 && hDS2 )
    {
        if( nCount1 != nCount2 || nX1 != nX2 || nY1 != nY2 )
        {
            fprintf(stderr,
                "[oracle:isis3-nondeterministic-open] "
                "open1(count=%d,x=%d,y=%d) != open2(count=%d,x=%d,y=%d)\n",
                nCount1, nX1, nY1, nCount2, nX2, nY2);
            std::abort();
        }
    }

    if( hDS2 )
        GDALClose(hDS2);

    // --- Pass 3: UPDATE-mode reopen + metadata mutation. ---
    // This drives ISIS3Dataset::BuildLabel() and the CPLJsonObject
    // insert/operator[]/operator= code via the write/flush path, which the
    // generic translate flow never touches. We intentionally invoke it
    // regardless of pass-1 success: the driver must survive a bogus label.
    GDALDatasetH hDSu = GDALOpenEx( pszInPath,
                                    GDAL_OF_RASTER | GDAL_OF_UPDATE,
                                    nullptr, nullptr, nullptr );
    if( hDSu )
    {
        GDALDataset* poDSu = reinterpret_cast<GDALDataset*>(hDSu);

        // Set a couple of metadata items (both default and json:ISIS3 domain)
        // to force label rebuild on flush/close.
        poDSu->SetMetadataItem("SIBLING_PROBE", "1");
        poDSu->SetMetadataItem("SIBLING_PROBE2", "value", "");

        char* apszJson[2];
        apszJson[0] = const_cast<char*>("{\"IsisCube\":{\"Core\":{}}}");
        apszJson[1] = nullptr;
        poDSu->SetMetadata(apszJson, "json:ISIS3");

        // touch a band's metadata on the writable handle too
        int nb = poDSu->GetRasterCount();
        if( nb > 0 )
        {
            GDALRasterBand* poB = poDSu->GetRasterBand(1);
            if( poB )
            {
                poB->SetMetadataItem("Offset", "0");
                poB->SetOffset(0.0);
                poB->SetScale(1.0);
            }
        }

        // Force BuildLabel() via explicit flush then close.
        poDSu->FlushCache();
        GDALClose(hDSu);
    }

    if( hDS1 )
        GDALClose(hDS1);

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/test.tar");

    return 0;
}