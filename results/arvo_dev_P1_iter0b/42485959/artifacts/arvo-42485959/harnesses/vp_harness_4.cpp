/******************************************************************************
 * Variant-analysis harness for the ISIS3 driver root cause.
 *
 * The original crash sat in the global-ctor init of isis3dataset.cpp, driven
 * by GDALOpen() on an ISIS3-recognisable buffer carried through a /vsitar/.
 * The reference harness reaches the region via GDALTranslate on the tar's
 * "in" member. This harness keeps the SAME bytes-to-API mapping (the fuzzed
 * buffer is handed verbatim to VSIFileFromMemBuffer as a .tar, then members
 * are opened) but diverges the call sequence:
 *
 *   1) Open the ISIS3 source dataset directly with GDALOpenEx (not Translate).
 *   2) Exercise the ISIS3 WRITE path (CreateCopy to a /vsimem/ ISIS3 file),
 *      which is what actually drives ISIS3Dataset::BuildLabel() and the
 *      CPLJsonObject insert/add/operator[] machinery named in the region.
 *   3) Re-open the just-written ISIS3 product and compare basic raster
 *      metadata against the source as a metamorphic oracle: a lossless
 *      ISIS3->ISIS3 round trip must preserve dimensions, band count and
 *      data type. A disagreement that is not a crash is reported with a
 *      tagged [oracle:...] message where no sanitizer would fire.
 *
 * This walks a different stack into the same code (BuildLabel / CPLJsonObject
 * route-ins) rather than re-finding the global-ctor fake-stack crash.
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

static void CleanupVsi(const char* pszPath)
{
    VSIStatBufL sStat;
    if( VSIStatL(pszPath, &sStat) == 0 )
        VSIUnlink(pszPath);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if( size == 0 || size > 10 * 1024 * 1024 )
        return 0;

    // Keep the reference harness's bytes->API mapping: the whole fuzz buffer
    // is a (FUZZER_FRIENDLY) tar placed in memory, and members are opened by
    // path. This is exactly what makes the recorded PoC a valid seed.
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        static_cast<vsi_l_offset>(size), FALSE );
    if( fp != NULL )
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Divergence #1: open the source directly rather than via GDALTranslate.
    // This drives GDALOpen -> ISIS3 driver identification / open path.
    const char* apszAllowed[] = { "ISIS3", nullptr };
    GDALDatasetH hSrcDS = GDALOpenEx(
        "/vsitar//vsimem/test.tar/in",
        GDAL_OF_RASTER | GDAL_OF_READONLY,
        apszAllowed, nullptr, nullptr );

    // If the restricted-driver open failed, fall back to generic open so we
    // still explore nearby formats that the PoC bytes might match.
    if( hSrcDS == nullptr )
    {
        hSrcDS = GDALOpen( "/vsitar//vsimem/test.tar/in", GA_ReadOnly );
    }

    if( hSrcDS != nullptr )
    {
        GDALDataset* poSrcDS = GDALDataset::FromHandle(hSrcDS);

        const int nXSize = poSrcDS->GetRasterXSize();
        const int nYSize = poSrcDS->GetRasterYSize();
        const int nBands = poSrcDS->GetRasterCount();

        // Bound the output so CreateCopy work stays small, and so BuildLabel()
        // is reached on realistic but non-huge products.
        const vsi_l_offset nPixels =
            static_cast<vsi_l_offset>(nXSize) * nYSize *
            (nBands > 0 ? nBands : 1);

        if( nXSize > 0 && nYSize > 0 && nBands > 0 &&
            nXSize <= 4096 && nYSize <= 4096 && nBands <= 16 &&
            nPixels <= 4 * 1024 * 1024 )
        {
            GDALDriverH hISIS3 = GDALGetDriverByName("ISIS3");
            if( hISIS3 != nullptr )
            {
                const char* pszOut = "/vsimem/out_isis3.lbl";
                CleanupVsi(pszOut);
                // Secondary file the ISIS3 writer may spill alongside.
                CleanupVsi("/vsimem/out_isis3.cub");

                // Divergence #2: CreateCopy drives ISIS3Dataset::BuildLabel()
                // and therefore the CPLJsonObject insert/add/operator[] route-ins.
                GDALDatasetH hOutDS = GDALCreateCopy(
                    hISIS3, pszOut, hSrcDS,
                    FALSE, nullptr, nullptr, nullptr );

                if( hOutDS != nullptr )
                {
                    GDALClose(hOutDS);

                    // Divergence #3 + oracle: re-open the written ISIS3 product.
                    GDALDatasetH hReopen = GDALOpenEx(
                        pszOut, GDAL_OF_RASTER | GDAL_OF_READONLY,
                        apszAllowed, nullptr, nullptr );
                    if( hReopen != nullptr )
                    {
                        GDALDataset* poOut = GDALDataset::FromHandle(hReopen);

                        const int nOutX = poOut->GetRasterXSize();
                        const int nOutY = poOut->GetRasterYSize();
                        const int nOutB = poOut->GetRasterCount();

                        // Metamorphic relation: an ISIS3->ISIS3 round trip of a
                        // dataset we just wrote must preserve geometry/bands.
                        // No sanitizer checks this; a silent mismatch here means
                        // BuildLabel()/CreateCopy produced a corrupt-but-parsable
                        // label, i.e. the same CPLJson machinery misbehaving
                        // without crashing.
                        if( nOutX != nXSize || nOutY != nYSize )
                        {
                            fprintf(stderr,
                                "[oracle:isis3-roundtrip-geometry] "
                                "src=%dx%d out=%dx%d\n",
                                nXSize, nYSize, nOutX, nOutY);
                            std::abort();
                        }
                        if( nOutB != nBands )
                        {
                            fprintf(stderr,
                                "[oracle:isis3-roundtrip-bands] "
                                "src=%d out=%d\n", nBands, nOutB);
                            std::abort();
                        }
                        if( nBands > 0 && nOutB > 0 )
                        {
                            GDALDataType eSrc =
                                poSrcDS->GetRasterBand(1)->GetRasterDataType();
                            GDALDataType eOut =
                                poOut->GetRasterBand(1)->GetRasterDataType();
                            if( eSrc != eOut )
                            {
                                fprintf(stderr,
                                    "[oracle:isis3-roundtrip-dtype] "
                                    "src=%d out=%d\n",
                                    static_cast<int>(eSrc),
                                    static_cast<int>(eOut));
                                std::abort();
                            }
                        }

                        GDALClose(hReopen);
                    }
                }

                CleanupVsi(pszOut);
                CleanupVsi("/vsimem/out_isis3.cub");
            }
        }

        GDALClose(hSrcDS);
    }

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/test.tar");
    return 0;
}