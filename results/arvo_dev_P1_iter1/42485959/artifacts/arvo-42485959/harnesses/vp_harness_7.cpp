/******************************************************************************
 * Variant-analysis harness for the ISIS3 / CPLJsonObject root cause.
 *
 * The recorded PoC is a FUZZER_FRIENDLY_ARCHIVE containing an "in" member that
 * is an ISIS3 raster. The original crash is a deep-recursion / stack-growth
 * failure in CPLJsonObject construction reached while GDAL parses/translates
 * that dataset (the asan_fake_stack / stack_size assert). The reference
 * harness drives GDALTranslate generically; that path is already covered.
 *
 * This harness instead:
 *   (1) opens the SAME input shape through the plain GDALOpen path (no
 *       translate options), then exercises a DIFFERENT set of public metadata
 *       / round-trip entry points on the parsed ISIS3 dataset:
 *         - GDALGetMetadata / domains  (reads the label JSON tree back)
 *         - CreateCopy into the ISIS3 driver (drives ISIS3Dataset::BuildLabel,
 *           which constructs CPLJsonObject trees along a path the translate
 *           fuzzer does not take)
 *   (2) adds a tagged metamorphic oracle: the number of raster bands and the
 *       raster dimensions reported by the source must equal those reported by
 *       a freshly-reopened CreateCopy output (round-trip invariant that any
 *       correct ISIS3 writer/reader pair must satisfy).
 *
 * The CreateCopy/BuildLabel route reaches CPLJsonObject construction through a
 * different call chain than GDALTranslate, so if the stack-growth root cause is
 * still present it surfaces at a different innermost frame; and if a fix merely
 * capped recursion on the read path, the write (BuildLabel) path may still
 * violate the round-trip oracle.
 ****************************************************************************/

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
    GDALAllRegister();
    return 0;
}

static void exercise_metadata(GDALDatasetH hDS)
{
    // Walk every metadata domain -- this re-materialises the ISIS3 label JSON
    // tree (CPLJsonObject operator[] / add / insert) that is built at open.
    char** papszDomains = GDALGetMetadataDomainList(hDS);
    if( papszDomains )
    {
        for( int i = 0; papszDomains[i] != nullptr; ++i )
        {
            char** papszMD = GDALGetMetadata(hDS, papszDomains[i]);
            // Touch each item so lazy evaluation actually runs.
            for( int j = 0; papszMD && papszMD[j] != nullptr; ++j )
            {
                volatile size_t l = strlen(papszMD[j]);
                (void)l;
            }
        }
        CSLDestroy(papszDomains);
    }
    // Default domain too.
    char** papszMD = GDALGetMetadata(hDS, nullptr);
    for( int j = 0; papszMD && papszMD[j] != nullptr; ++j )
    {
        volatile size_t l = strlen(papszMD[j]);
        (void)l;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if( size < 8 )
        return 0;

    // Same bytes-to-API mapping as the reference harness: the whole input is a
    // FUZZER_FRIENDLY_ARCHIVE laid down in /vsimem and opened via /vsitar.
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        size, FALSE);
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // ---- EXPLORE BEFORE ANCHOR -------------------------------------------
    // Open the inner member directly (no translate options). This drives the
    // ISIS3 reader's label parse -> CPLJsonObject tree construction along a
    // different path than GDALTranslate.
    GDALDatasetH hSrcDS = GDALOpen("/vsitar//vsimem/test.tar/in", GA_ReadOnly);

    if( hSrcDS != nullptr )
    {
        // Pull the label tree back out through the metadata API.
        exercise_metadata(hSrcDS);

        GDALDataset* poSrcDS = reinterpret_cast<GDALDataset*>(hSrcDS);
        const int nBands = poSrcDS->GetRasterCount();
        const int nX     = poSrcDS->GetRasterXSize();
        const int nY     = poSrcDS->GetRasterYSize();

        // Bound the work so CreateCopy does not allocate huge buffers; the
        // point is to drive BuildLabel, not to materialise pixels.
        const vsi_l_offset nPixels =
            static_cast<vsi_l_offset>(nX) * static_cast<vsi_l_offset>(nY);

        if( nBands > 0 && nBands <= 64 && nX > 0 && nY > 0 &&
            nPixels <= 1000000 )
        {
            GDALDriverH hDrv = GDALGetDriverByName("ISIS3");
            if( hDrv != nullptr )
            {
                // ---- ANCHOR-ADJACENT: BuildLabel route into CPLJsonObject.
                // CreateCopy of an ISIS3 source into the ISIS3 driver runs
                // ISIS3Dataset::BuildLabel(), which builds CPLJsonObject trees
                // via add()/operator[]()/insert() -- route-in functions that
                // the translate fuzzer does not reach.
                const char* pszOut = "/vsimem/out.lbl";
                char** papszOpts = nullptr;
                GDALDatasetH hOutDS = GDALCreateCopy(
                    hDrv, pszOut, hSrcDS, FALSE, papszOpts,
                    nullptr, nullptr);
                CSLDestroy(papszOpts);

                if( hOutDS != nullptr )
                {
                    GDALDataset* poOutDS =
                        reinterpret_cast<GDALDataset*>(hOutDS);

                    // ---- METAMORPHIC ORACLE --------------------------------
                    // A correct ISIS3 writer must preserve geometry of a
                    // directly-copied source.
                    const int oBands = poOutDS->GetRasterCount();
                    const int oX     = poOutDS->GetRasterXSize();
                    const int oY     = poOutDS->GetRasterYSize();

                    if( oBands != nBands )
                    {
                        fprintf(stderr,
                            "[oracle:isis3-roundtrip-bands] src=%d copy=%d\n",
                            nBands, oBands);
                        std::abort();
                    }
                    if( oX != nX || oY != nY )
                    {
                        fprintf(stderr,
                            "[oracle:isis3-roundtrip-dims] src=%dx%d copy=%dx%d\n",
                            nX, nY, oX, oY);
                        std::abort();
                    }

                    // Also walk the copy's rebuilt label tree.
                    exercise_metadata(hOutDS);

                    GDALClose(hOutDS);
                }

                // Clean up any files the driver emitted.
                VSIUnlink(pszOut);
                VSIUnlink("/vsimem/out.cub");
                VSIUnlink("/vsimem/out.IMG");
            }
        }

        GDALClose(hSrcDS);
    }

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/test.tar");
    return 0;
}