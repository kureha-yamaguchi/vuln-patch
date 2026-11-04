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

static void DoInit()
{
    CPLSetConfigOption("CPL_TMPDIR", "/tmp");
    CPLSetConfigOption("DISABLE_OPEN_REAL_NETCDF_FILES", "YES");
    CPLSetConfigOption("GDAL_PDF_RENDERING_OPTIONS", "RASTER,VECTOR");
    CPLSetConfigOption("GDAL_WMS_ABORT_CURL_REQUEST", "YES");
    GDALAllRegister();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static bool inited = false;
    if( !inited )
    {
        DoInit();
        inited = true;
    }

    // Keep the reference harness byte-to-API mapping EXACTLY: the raw bytes
    // are a FUZZER_FRIENDLY_ARCHIVE tar put into /vsimem/test.tar and read via
    // /vsitar//vsimem/test.tar/in .
    VSILFILE* fp = VSIFileFromMemBuffer( "/vsimem/test.tar",
            reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
            size, FALSE );
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // -----------------------------------------------------------------
    // EXPLORATION ROUTE H3: open the crafted TIFF as a dataset and drive
    // the GTiffRasterBand::GetMetadataItem() path with BLOCK_OFFSET_x_y /
    // BLOCK_SIZE_x_y queries. GetMetadataItem for that domain calls
    // IsBlockAvailable(nBlockId) directly, indexing the possibly-undersized
    // deferred-strile arrays without an independent bound check.
    //
    // This runs BEFORE the anchored GDALTranslate call, so on the FIXED
    // build (where the CreateCopy path no longer crashes) the whole
    // GetMetadataItem route is explored by the fuzzer.
    // -----------------------------------------------------------------
    {
        GDALDatasetH hDS = GDALOpen( "/vsitar//vsimem/test.tar/in",
                                     GA_ReadOnly );
        if( hDS != NULL )
        {
            GDALDataset* poDS = reinterpret_cast<GDALDataset*>(hDS);
            const int nBands = poDS->GetRasterCount();
            const int nXSize = poDS->GetRasterXSize();
            const int nYSize = poDS->GetRasterYSize();

            // Derive candidate block indices from the raster geometry and
            // from the fuzz bytes directly, so the fuzzer owns the x/y we
            // probe and can push them past the allocated strip arrays.
            // Do NOT clamp these into "safe" ranges.
            unsigned carve_x = 0, carve_y = 0;
            if( size >= 8 )
            {
                carve_x = (static_cast<unsigned>(data[size-1]) << 8) |
                           static_cast<unsigned>(data[size-2]);
                carve_y = (static_cast<unsigned>(data[size-3]) << 8) |
                           static_cast<unsigned>(data[size-4]);
            }

            for( int iBand = 1; iBand <= nBands && iBand <= 4; ++iBand )
            {
                GDALRasterBand* poBand = poDS->GetRasterBand(iBand);
                if( poBand == NULL )
                    continue;

                int nBXS = 0, nBYS = 0;
                poBand->GetBlockSize(&nBXS, &nBYS);

                // Block grid dimensions, guarding against zero.
                int nBlocksPerRow = 1;
                int nBlocksPerCol = 1;
                if( nBXS > 0 )
                    nBlocksPerRow = (nXSize + nBXS - 1) / nBXS;
                if( nBYS > 0 )
                    nBlocksPerCol = (nYSize + nBYS - 1) / nBYS;
                if( nBlocksPerRow < 1 ) nBlocksPerRow = 1;
                if( nBlocksPerCol < 1 ) nBlocksPerCol = 1;

                // A handful of block coordinates, including ones derived from
                // the fuzz bytes and ones intentionally beyond the valid grid,
                // which exercise the undersized-array index in IsBlockAvailable.
                const unsigned xs[] = {
                    0u,
                    static_cast<unsigned>(nBlocksPerRow > 0 ? nBlocksPerRow - 1 : 0),
                    static_cast<unsigned>(nBlocksPerRow),
                    carve_x % 65536u,
                    carve_x
                };
                const unsigned ys[] = {
                    0u,
                    static_cast<unsigned>(nBlocksPerCol > 0 ? nBlocksPerCol - 1 : 0),
                    static_cast<unsigned>(nBlocksPerCol),
                    carve_y % 65536u,
                    carve_y
                };

                for( size_t ix = 0; ix < sizeof(xs)/sizeof(xs[0]); ++ix )
                {
                    for( size_t iy = 0; iy < sizeof(ys)/sizeof(ys[0]); ++iy )
                    {
                        char szName[128];

                        snprintf(szName, sizeof(szName),
                                 "BLOCK_OFFSET_%u_%u", xs[ix], ys[iy]);
                        poBand->GetMetadataItem(szName, "TIFF");

                        snprintf(szName, sizeof(szName),
                                 "BLOCK_SIZE_%u_%u", xs[ix], ys[iy]);
                        poBand->GetMetadataItem(szName, "TIFF");
                    }
                }
            }

            GDALClose(hDS);
        }
    }

    // -----------------------------------------------------------------
    // ANCHOR: reproduce the reference-harness mapping so the recorded PoC
    // still drives GDALTranslate -> GTiffDataset::CreateCopy ->
    // GDALDatasetCopyWholeRaster -> IGetDataCoverageStatus -> IsBlockAvailable.
    // -----------------------------------------------------------------
    {
        char** papszArgv = NULL;
        papszArgv = CSLAddString(papszArgv, "-limit_outsize");
        papszArgv = CSLAddString(papszArgv, "1000000");

        VSILFILE* fpCmd = VSIFOpenL("/vsitar//vsimem/test.tar/cmd.txt", "rb");
        if( fpCmd != NULL )
        {
            const char* pszLine = NULL;
            while( (pszLine = CPLReadLineL(fpCmd)) != NULL )
            {
                if( !EQUAL(pszLine, "-limit_outsize") )
                    papszArgv = CSLAddString(papszArgv, pszLine);
            }
            VSIFCloseL(fpCmd);
        }

        if( papszArgv != NULL )
        {
            GDALTranslateOptions* psOptions =
                GDALTranslateOptionsNew(papszArgv, NULL);
            if( psOptions )
            {
                GDALDatasetH hSrcDS =
                    GDALOpen( "/vsitar//vsimem/test.tar/in", GA_ReadOnly );
                if( hSrcDS != NULL )
                {
                    GDALDatasetH hOutDS = GDALTranslate(
                        "/vsimem/out.tif", hSrcDS, psOptions, NULL );
                    if( hOutDS != NULL )
                        GDALClose(hOutDS);
                    GDALClose(hSrcDS);
                }
                GDALTranslateOptionsFree(psOptions);
            }
            CSLDestroy(papszArgv);
        }
    }

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/out.tif");
    VSIUnlink("/vsimem/test.tar");

    return 0;
}