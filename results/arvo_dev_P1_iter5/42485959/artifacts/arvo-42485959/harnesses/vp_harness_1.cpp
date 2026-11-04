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

// H2: drive the same corrupted striped GeoTIFF (oversized StripOffsets /
// StripByteCounts tdir_count, truncated strile arrays) into
// GTiffRasterBand::GetMetadataItem -> GTiffDataset::IsBlockAvailable via the
// BLOCK_OFFSET_i_j / BLOCK_SIZE_i_j metadata keys in the TIFF domain.
//
// The reference harness passes the raw fuzz bytes (a FUZZER_FRIENDLY_ARCHIVE
// containing a member named "in") straight to a /vsimem file and opens
// "/vsitar//vsimem/...". We keep that EXACT bytes->file mapping so the recorded
// PoC remains a valid seed, then diverge by querying band metadata items
// instead of running GDALTranslate.

static void EnsureInit()
{
    static bool inited = false;
    if( !inited )
    {
        CPLSetConfigOption("CPL_TMPDIR", "/tmp");
        CPLSetConfigOption("GDAL_WMS_ABORT_CURL_REQUEST", "YES");
        GDALAllRegister();
        inited = true;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    if( size == 0 )
        return 0;

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Same bytes->file mapping as the reference harness: the whole input is a
    // FUZZER_FRIENDLY_ARCHIVE (tar-like) and we open the "in" member through
    // the /vsitar layer. No re-encoding, no length prefix.
    const char* pszTar = "/vsimem/h2_test.tar";
    VSILFILE* fp = VSIFileFromMemBuffer(
        pszTar,
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        static_cast<vsi_l_offset>(size), FALSE );
    if( fp != NULL )
        VSIFCloseL(fp);

    GDALDatasetH hDS = GDALOpen( "/vsitar//vsimem/h2_test.tar/in", GA_ReadOnly );

    if( hDS != NULL )
    {
        const int nBands = GDALGetRasterCount(hDS);
        for( int iBand = 1; iBand <= nBands && iBand <= 4; ++iBand )
        {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, iBand);
            if( hBand == NULL )
                continue;

            // Number of blocks across/down: GetMetadataItem for the block
            // keys passes a block id derived from i/j to IsBlockAvailable.
            // We let the fuzzer-controlled raster dimensions / block sizes
            // (parsed by GDAL from the TIFF) drive the ranges, but also probe
            // a few deliberately large indices carved from the fuzz bytes so
            // nBlockId can exceed the truncated strile array size.
            int nBlockXSize = 0, nBlockYSize = 0;
            GDALGetBlockSize(hBand, &nBlockXSize, &nBlockYSize);

            const int nXSize = GDALGetRasterBandXSize(hBand);
            const int nYSize = GDALGetRasterBandYSize(hBand);

            int nBlocksPerRow = 1;
            int nBlocksPerCol = 1;
            if( nBlockXSize > 0 )
                nBlocksPerRow = (nXSize + nBlockXSize - 1) / nBlockXSize;
            if( nBlockYSize > 0 )
                nBlocksPerCol = (nYSize + nBlockYSize - 1) / nBlockYSize;

            // Cap enumeration so per-input work stays small/fast.
            if( nBlocksPerRow > 64 ) nBlocksPerRow = 64;
            if( nBlocksPerCol > 64 ) nBlocksPerCol = 64;
            if( nBlocksPerRow < 1 )  nBlocksPerRow = 1;
            if( nBlocksPerCol < 1 )  nBlocksPerCol = 1;

            for( int j = 0; j < nBlocksPerCol; ++j )
            {
                for( int i = 0; i < nBlocksPerRow; ++i )
                {
                    char szName[64];

                    snprintf(szName, sizeof(szName), "BLOCK_OFFSET_%d_%d", i, j);
                    GDALGetMetadataItem(hBand, szName, "TIFF");

                    snprintf(szName, sizeof(szName), "BLOCK_SIZE_%d_%d", i, j);
                    GDALGetMetadataItem(hBand, szName, "TIFF");
                }
            }

            // Also probe indices carved directly from the fuzz bytes so the
            // fuzzer can push nBlockId past the truncated strile array count
            // (the stated root cause) even when the declared geometry is small.
            if( size >= 4 )
            {
                int extra[2];
                extra[0] = (int)((unsigned)data[0] | ((unsigned)data[1] << 8));
                extra[1] = (int)((unsigned)data[2] | ((unsigned)data[3] << 8));
                for( int k = 0; k < 2; ++k )
                {
                    int idx = extra[k] & 0xFFFF;
                    char szName[64];
                    snprintf(szName, sizeof(szName), "BLOCK_OFFSET_%d_0", idx);
                    GDALGetMetadataItem(hBand, szName, "TIFF");
                    snprintf(szName, sizeof(szName), "BLOCK_SIZE_%d_0", idx);
                    GDALGetMetadataItem(hBand, szName, "TIFF");
                }
            }
        }

        GDALClose(hDS);
    }

    CPLPopErrorHandler();

    VSIUnlink(pszTar);

    return 0;
}