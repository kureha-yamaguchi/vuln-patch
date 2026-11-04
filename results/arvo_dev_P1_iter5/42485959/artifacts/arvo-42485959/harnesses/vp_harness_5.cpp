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
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // Ensure library is initialized even if LLVMFuzzerInitialize wasn't called.
    static bool bInit = false;
    if( !bInit )
    {
        GDALAllRegister();
        bInit = true;
    }

    // Keep the reference harness's byte-to-API mapping EXACTLY: the whole
    // (data,size) buffer is the FUZZER_FRIENDLY_ARCHIVE tar put into
    // /vsimem/test.tar, and the TIFF lives at /vsitar//vsimem/test.tar/in .
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        size, FALSE );
    if( fp != NULL )
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Open the source dataset the same way the reference harness does.
    GDALDatasetH hSrcDS =
        GDALOpen( "/vsitar//vsimem/test.tar/in", GA_ReadOnly );

    if( hSrcDS != NULL )
    {
        const int nBands = GDALGetRasterCount(hSrcDS);

        // Explore H2: drive the parsed GTiff dataset through
        // GTiffRasterBand::GetMetadataItem for the block-offset / block-size
        // keys, which call IsBlockAvailable with block ids derived from the
        // requested (i,j) pair and the raster blocking.  This exercises the
        // same tdir_count-trusting index path as the recorded PoC, but via a
        // different public entry point (GDALGetMetadataItem).
        //
        // We also let the fuzzer vary the block index carved from the input,
        // so that higher block ids are probed (the overflow depends on the
        // relation between the requested block id and the truncated strile
        // array length).

        // Carve a couple of candidate block indices from the raw input so the
        // fuzzer controls which blocks are queried.  Do not clamp them.
        unsigned carveI = 0, carveJ = 0;
        if( size >= 4 )
        {
            carveI = (static_cast<unsigned>(data[size - 4]) << 8) |
                      static_cast<unsigned>(data[size - 3]);
            carveJ = (static_cast<unsigned>(data[size - 2]) << 8) |
                      static_cast<unsigned>(data[size - 1]);
        }

        const int nBandsToProbe = (nBands > 0) ? ((nBands < 4) ? nBands : 4) : 0;

        for( int iBand = 1; iBand <= nBandsToProbe; ++iBand )
        {
            GDALRasterBandH hBand = GDALGetRasterBand(hSrcDS, iBand);
            if( hBand == NULL )
                continue;

            int nBlockXSize = 0, nBlockYSize = 0;
            GDALGetBlockSize(hBand, &nBlockXSize, &nBlockYSize);

            int nXSize = GDALGetRasterBandXSize(hBand);
            int nYSize = GDALGetRasterBandYSize(hBand);

            int nBlocksPerRow = 1;
            int nBlocksPerCol = 1;
            if( nBlockXSize > 0 )
                nBlocksPerRow = (nXSize + nBlockXSize - 1) / nBlockXSize;
            if( nBlockYSize > 0 )
                nBlocksPerCol = (nYSize + nBlockYSize - 1) / nBlockYSize;
            if( nBlocksPerRow < 1 ) nBlocksPerRow = 1;
            if( nBlocksPerCol < 1 ) nBlocksPerCol = 1;

            // Build a small set of (i,j) candidates: the natural block
            // extents plus fuzzer-carved ones.  These feed directly into the
            // BLOCK_OFFSET_i_j / BLOCK_SIZE_i_j parsing, which turns (i,j)
            // into a block id and calls IsBlockAvailable.
            unsigned candidatesI[6];
            unsigned candidatesJ[6];
            int nCand = 0;

            candidatesI[nCand] = 0;
            candidatesJ[nCand] = 0; ++nCand;

            candidatesI[nCand] = static_cast<unsigned>(nBlocksPerRow - 1);
            candidatesJ[nCand] = static_cast<unsigned>(nBlocksPerCol - 1); ++nCand;

            // One beyond the last block (probes the boundary where the strile
            // array may be shorter than tdir_count).
            candidatesI[nCand] = static_cast<unsigned>(nBlocksPerRow);
            candidatesJ[nCand] = static_cast<unsigned>(nBlocksPerCol); ++nCand;

            // Fuzzer-carved indices (unclamped on purpose).
            candidatesI[nCand] = carveI % 65536u;
            candidatesJ[nCand] = carveJ % 65536u; ++nCand;

            candidatesI[nCand] = carveJ % 4096u;
            candidatesJ[nCand] = carveI % 4096u; ++nCand;

            candidatesI[nCand] = static_cast<unsigned>(nBlocksPerRow) + (carveI & 0xFFu);
            candidatesJ[nCand] = static_cast<unsigned>(nBlocksPerCol) + (carveJ & 0xFFu); ++nCand;

            for( int c = 0; c < nCand; ++c )
            {
                char szName[64];

                snprintf(szName, sizeof(szName), "BLOCK_OFFSET_%u_%u",
                         candidatesI[c], candidatesJ[c]);
                GDALGetMetadataItem(hBand, szName, "TIFF");

                snprintf(szName, sizeof(szName), "BLOCK_SIZE_%u_%u",
                         candidatesI[c], candidatesJ[c]);
                GDALGetMetadataItem(hBand, szName, "TIFF");
            }
        }

        GDALClose(hSrcDS);
    }

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/test.tar");

    return 0;
}