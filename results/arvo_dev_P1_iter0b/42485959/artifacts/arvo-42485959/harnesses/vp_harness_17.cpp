/******************************************************************************
 * Sibling-bug harness for the ISIS3 driver CPLJsonObject region.
 *
 * Anchor: same bytes->API mapping as gdal_translate_fuzzer.cpp
 *   (data,size) -> /vsimem/test.tar -> /vsitar//vsimem/test.tar/in opened as
 *   a GDAL dataset. The ISIS3 driver's label machinery (CPLJsonObject tree)
 *   is the root-cause region.
 *
 * Explore: instead of re-walking the GDALTranslate generic path that re-finds
 *   the already-known asan_thread.cc:203 assert, we drive the SAME parsed
 *   dataset state through DIFFERENT entry points / call orders:
 *     - CreateCopy into the ISIS3 driver (exercises ISIS3Dataset::BuildLabel
 *       and thus CPLJsonObject::insert / operator[] / add / operator= on a
 *       freshly built label tree rather than only read-side parsing),
 *     - repeated / re-entrant metadata + band queries on the source,
 *   so the stack into the touched CPLJsonObject constructors differs from the
 *   original PoC path.
 *
 * Oracle: ISIS3 write-then-read round trip should preserve raster geometry
 *   (band count, X, Y). A disagreement that is not a library-signalled error
 *   indicates the label-building region produced an inconsistent dataset ->
 *   [oracle:isis3_roundtrip].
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
    // Keep generated rasters tiny so CreateCopy cannot blow up memory.
    GDALAllRegister();
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *buf, size_t len)
{
    // ---- 1) Anchor: same bytes->API mapping as the reference harness ----
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(buf)), len, FALSE);
    if( fp != nullptr )
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hSrcDS = GDALOpen("/vsitar//vsimem/test.tar/in", GA_ReadOnly);

    if( hSrcDS != nullptr )
    {
        GDALDataset* poSrcDS = reinterpret_cast<GDALDataset*>(hSrcDS);

        const int nBands = poSrcDS->GetRasterCount();
        const int nXSize = poSrcDS->GetRasterXSize();
        const int nYSize = poSrcDS->GetRasterYSize();

        // ---- 2a) Re-entrant metadata exercise on the source. ----
        // Touches the ISIS3 driver's label (CPLJsonObject tree) accessors
        // along a different call order than GDALTranslate.
        for( int pass = 0; pass < 2; ++pass )
        {
            (void)poSrcDS->GetMetadata(nullptr);
            (void)poSrcDS->GetMetadata("json:ISIS3");
            (void)poSrcDS->GetMetadataItem("", "");
            char** papszDomains = poSrcDS->GetMetadataDomainList();
            if( papszDomains )
            {
                for( char** p = papszDomains; *p; ++p )
                    (void)poSrcDS->GetMetadata(*p);
                CSLDestroy(papszDomains);
            }
            for( int i = 1; i <= nBands && i <= 8; ++i )
            {
                GDALRasterBand* poBand = poSrcDS->GetRasterBand(i);
                if( poBand )
                {
                    (void)poBand->GetMetadata(nullptr);
                    (void)poBand->GetMetadataItem("", "");
                    int bSuccess = FALSE;
                    (void)poBand->GetNoDataValue(&bSuccess);
                    (void)poBand->GetUnitType();
                    (void)poBand->GetOffset(&bSuccess);
                    (void)poBand->GetScale(&bSuccess);
                }
            }
        }

        // ---- 2b) Different entry point: CreateCopy into ISIS3. ----
        // This drives ISIS3Dataset::BuildLabel() and hence the
        // CPLJsonObject::insert / operator[] / add / operator= route-in
        // functions that the generic translate path does not hit the same way.
        // Only attempt for small, sane rasters so we stay inside limits.
        if( nBands > 0 && nBands <= 8 &&
            nXSize > 0 && nXSize <= 256 &&
            nYSize > 0 && nYSize <= 256 )
        {
            GDALDriverH hISIS3 = GDALGetDriverByName("ISIS3");
            if( hISIS3 != nullptr )
            {
                const char* pszOut = "/vsimem/out.lbl";
                char** papszOpts = nullptr;
                // Keep it light; let the driver build its own label tree.
                GDALDatasetH hOutDS = GDALCreateCopy(
                    hISIS3, pszOut, hSrcDS, FALSE, papszOpts,
                    nullptr, nullptr);
                CSLDestroy(papszOpts);

                if( hOutDS != nullptr )
                {
                    GDALDataset* poOutDS =
                        reinterpret_cast<GDALDataset*>(hOutDS);

                    const int nOutBands = poOutDS->GetRasterCount();
                    const int nOutX = poOutDS->GetRasterXSize();
                    const int nOutY = poOutDS->GetRasterYSize();

                    // Exercise the freshly-built label metadata too.
                    (void)poOutDS->GetMetadata("json:ISIS3");
                    (void)poOutDS->GetMetadata(nullptr);

                    GDALClose(hOutDS);

                    // ---- 3) Metamorphic oracle: round-trip geometry ----
                    // A correct ISIS3 CreateCopy must preserve raster geometry.
                    // If the library *succeeded* (returned a dataset) but the
                    // geometry mutated, the label-building region produced an
                    // inconsistent result -- a wrong-output sibling no
                    // sanitizer flags.
                    if( nOutBands != nBands ||
                        nOutX != nXSize ||
                        nOutY != nYSize )
                    {
                        // Re-open and double-check before reporting, to avoid
                        // false positives from driver-internal reinterpretation.
                        GDALDatasetH hReopen =
                            GDALOpen(pszOut, GA_ReadOnly);
                        bool bConfirm = true;
                        if( hReopen != nullptr )
                        {
                            GDALDataset* poRe =
                                reinterpret_cast<GDALDataset*>(hReopen);
                            if( poRe->GetRasterCount() == nBands &&
                                poRe->GetRasterXSize() == nXSize &&
                                poRe->GetRasterYSize() == nYSize )
                            {
                                bConfirm = false; // reopen matches source
                            }
                            GDALClose(hReopen);
                        }
                        if( bConfirm )
                        {
                            fprintf(stderr,
                                "[oracle:isis3_roundtrip] ISIS3 CreateCopy "
                                "changed geometry: src(b=%d,x=%d,y=%d) "
                                "out(b=%d,x=%d,y=%d)\n",
                                nBands, nXSize, nYSize,
                                nOutBands, nOutX, nOutY);
                            std::abort();
                        }
                    }
                }
                VSIUnlink(pszOut);
                VSIUnlink("/vsimem/out.cub");
            }
        }

        GDALClose(hSrcDS);
    }

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/test.tar");

    return 0;
}