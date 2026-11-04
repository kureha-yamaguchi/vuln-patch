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

static bool g_bInit = false;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if( !g_bInit )
    {
        // Ensure registration even if LLVMFuzzerInitialize wasn't called.
        GDALAllRegister();
        g_bInit = true;
    }

    // Keep the reference harness's byte-to-API mapping EXACTLY: the whole
    // (data,size) buffer is the FUZZER_FRIENDLY_ARCHIVE tar, mounted as a
    // /vsimem tar, and we open the member named "in". This is what makes the
    // recorded PoC a valid seed.
    VSILFILE* fp = VSIFileFromMemBuffer( "/vsimem/test.tar",
            reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)), size, FALSE );
    if( fp != NULL )
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hSrcDS = GDALOpen( "/vsitar//vsimem/test.tar/in", GA_ReadOnly );
    if( hSrcDS != NULL )
    {
        GDALDataset* poSrcDS = reinterpret_cast<GDALDataset*>(hSrcDS);

        const int nBandCount = poSrcDS->GetRasterCount();

        // Cap the number of bands / blocks we probe so we stay fast while
        // still letting the fuzzer drive the block indices into out-of-range
        // territory. The block-index strings are what reach IsBlockAvailable
        // through GTiffRasterBand::GetMetadataItem.
        const int nBandsToProbe = (nBandCount > 8) ? 8 : nBandCount;

        for( int iBand = 1; iBand <= nBandsToProbe; ++iBand )
        {
            GDALRasterBand* poBand = poSrcDS->GetRasterBand(iBand);
            if( poBand == NULL )
                continue;

            int nBlockXSize = 0;
            int nBlockYSize = 0;
            poBand->GetBlockSize(&nBlockXSize, &nBlockYSize);

            const int nRasterX = poBand->GetXSize();
            const int nRasterY = poBand->GetYSize();

            int nBlocksPerRow = 1;
            int nBlocksPerCol = 1;
            if( nBlockXSize > 0 )
                nBlocksPerRow = (nRasterX + nBlockXSize - 1) / nBlockXSize;
            if( nBlockYSize > 0 )
                nBlocksPerCol = (nRasterY + nBlockYSize - 1) / nBlockYSize;

            if( nBlocksPerRow < 1 ) nBlocksPerRow = 1;
            if( nBlocksPerCol < 1 ) nBlocksPerCol = 1;

            // Probe the valid grid range. GetMetadataItem with BLOCK_OFFSET_
            // / BLOCK_SIZE_ keys in the TIFF domain calls IsBlockAvailable
            // with a block id derived from these i/j. The vulnerability is
            // that IsBlockAvailable trusts td_stripoffset/td_stripbytecount
            // being as long as tdir_count; a truncated strile array read
            // past the allocation when the block id is within the declared
            // (but not the allocated) range.
            const int nMaxX = (nBlocksPerRow > 64) ? 64 : nBlocksPerRow;
            const int nMaxY = (nBlocksPerCol > 64) ? 64 : nBlocksPerCol;

            for( int j = 0; j < nMaxY; ++j )
            {
                for( int i = 0; i < nMaxX; ++i )
                {
                    char szKey[64];

                    snprintf(szKey, sizeof(szKey), "BLOCK_OFFSET_%d_%d", i, j);
                    poBand->GetMetadataItem(szKey, "TIFF");

                    snprintf(szKey, sizeof(szKey), "BLOCK_SIZE_%d_%d", i, j);
                    poBand->GetMetadataItem(szKey, "TIFF");
                }
            }

            // Explicitly drive OUT-OF-RANGE block indices carved from the
            // fuzz bytes. This is the key to discovering sibling bugs: give
            // the fuzzer the whole range of block ids, not just the safe
            // grid. These can exceed tdir_count and nStripArrayAlloc in the
            // many combinations the fuzzer explores.
            if( size >= 8 )
            {
                // Carve two 32-bit indices from the trailing fuzz bytes so
                // mutations of the PoC vary them.
                uint32_t ri, rj;
                memcpy(&ri, data + (size - 8), 4);
                memcpy(&rj, data + (size - 4), 4);

                // Mix in the band so different bands probe different ids.
                ri ^= static_cast<uint32_t>(iBand * 2654435761u);
                rj ^= static_cast<uint32_t>(iBand * 40503u);

                // Keep the absolute indices bounded enough that snprintf is
                // sane but still well beyond typical valid ranges. We do NOT
                // clamp them to the safe grid — that is the whole point.
                const int i0 = static_cast<int>(ri % 100000u);
                const int j0 = static_cast<int>(rj % 100000u);

                char szKey[64];

                snprintf(szKey, sizeof(szKey), "BLOCK_OFFSET_%d_%d", i0, j0);
                poBand->GetMetadataItem(szKey, "TIFF");

                snprintf(szKey, sizeof(szKey), "BLOCK_SIZE_%d_%d", i0, j0);
                poBand->GetMetadataItem(szKey, "TIFF");

                // Also probe values that are just past the end of the valid
                // grid in each dimension; a classic off-by-one over the
                // declared-vs-allocated count boundary.
                snprintf(szKey, sizeof(szKey), "BLOCK_OFFSET_%d_%d",
                         nBlocksPerRow, nBlocksPerCol);
                poBand->GetMetadataItem(szKey, "TIFF");

                snprintf(szKey, sizeof(szKey), "BLOCK_SIZE_%d_%d",
                         nBlocksPerRow - 1, nBlocksPerCol - 1);
                poBand->GetMetadataItem(szKey, "TIFF");

                // Sweep a few large linear ids expressed as the grid so the
                // derived block id lands between tdir_count and the real
                // allocation for various truncation amounts.
                for( int k = 0; k < 4; ++k )
                {
                    const int idx = (i0 + k) % 200000;
                    snprintf(szKey, sizeof(szKey), "BLOCK_OFFSET_%d_%d",
                             idx, 0);
                    poBand->GetMetadataItem(szKey, "TIFF");
                }
            }
        }

        GDALClose(hSrcDS);
    }

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/test.tar");

    return 0;
}