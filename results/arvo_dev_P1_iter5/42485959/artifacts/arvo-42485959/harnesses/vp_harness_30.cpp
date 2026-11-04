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
    // Keep the reference harness byte-to-API mapping EXACTLY: the PoC is a
    // FUZZER_FRIENDLY_ARCHIVE; the inner file "in" is a classic striped
    // GeoTIFF whose StripOffsets/StripByteCounts tdir_count can exceed the
    // actually-allocated strile arrays. The reference harness opens
    // /vsitar//vsimem/test.tar/in with GA_ReadOnly. We replicate that so the
    // recorded PoC is a valid seed, then diverge: instead of driving
    // GDALTranslate/CreateCopy, we query per-block metadata items
    // (BLOCK_OFFSET_i_j / BLOCK_SIZE_i_j) in the TIFF domain, which route
    // through GTiffRasterBand::GetMetadataItem -> GTiffDataset::IsBlockAvailable
    // (sibling hypothesis H2), indexing td_stripoffset/td_stripbytecount by a
    // block id up to the number of blocks and trusting tdir_count.

    // Create the in-memory archive from the raw fuzz bytes (same construction
    // as the reference harness: no length prefix, no re-encoding).
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        static_cast<vsi_l_offset>(size), FALSE );
    if( fp != nullptr )
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hDS = GDALOpen( "/vsitar//vsimem/test.tar/in", GA_ReadOnly );
    if( hDS != nullptr )
    {
        const int nBands = GDALGetRasterCount(hDS);
        for( int iBand = 1; iBand <= nBands && iBand <= 4; ++iBand )
        {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, iBand);
            if( hBand == nullptr )
                continue;

            // Query a bounded set of per-block offset/size metadata items in
            // the TIFF domain. Each such query drives
            // GTiffRasterBand::GetMetadataItem -> IsBlockAvailable with a
            // block id parsed from the key, exercising the same unchecked
            // td_stripoffset/td_stripbytecount indexing as the crash site via
            // a different public entry point (GDALGetMetadataItem).
            int nBlockXSize = 0, nBlockYSize = 0;
            GDALGetBlockSize(hBand, &nBlockXSize, &nBlockYSize);
            if( nBlockXSize <= 0 ) nBlockXSize = 1;
            if( nBlockYSize <= 0 ) nBlockYSize = 1;

            const int nBandXSize = GDALGetRasterBandXSize(hBand);
            const int nBandYSize = GDALGetRasterBandYSize(hBand);

            int nBlocksPerRow = (nBandXSize + nBlockXSize - 1) / nBlockXSize;
            int nBlocksPerCol = (nBandYSize + nBlockYSize - 1) / nBlockYSize;
            if( nBlocksPerRow < 1 ) nBlocksPerRow = 1;
            if( nBlocksPerCol < 1 ) nBlocksPerCol = 1;

            // Cap the probing so per-input work stays small/fast, but still
            // cover block ids past the nominal end so a short strile array is
            // exercised. We deliberately probe a couple extra blocks beyond
            // the computed geometry to stress the tdir_count trust.
            const int nMaxX = (nBlocksPerRow < 64 ? nBlocksPerRow : 64) + 2;
            const int nMaxY = (nBlocksPerCol < 64 ? nBlocksPerCol : 64) + 2;

            for( int j = 0; j < nMaxY; ++j )
            {
                for( int i = 0; i < nMaxX; ++i )
                {
                    char szKey[64];

                    snprintf(szKey, sizeof(szKey), "BLOCK_OFFSET_%d_%d", i, j);
                    const char* pszOff =
                        GDALGetMetadataItem(hBand, szKey, "TIFF");
                    (void)pszOff;

                    snprintf(szKey, sizeof(szKey), "BLOCK_SIZE_%d_%d", i, j);
                    const char* pszSz =
                        GDALGetMetadataItem(hBand, szKey, "TIFF");
                    (void)pszSz;
                }
            }

            // Also feed fuzz-controlled block indices so the fuzzer can steer
            // the block id (and thus the array index) directly, giving it the
            // whole range rather than only the geometry-derived values.
            if( size >= 8 )
            {
                int fi = (int)((uint32_t)data[0] | ((uint32_t)data[1] << 8));
                int fj = (int)((uint32_t)data[2] | ((uint32_t)data[3] << 8));
                char szKey[64];
                snprintf(szKey, sizeof(szKey), "BLOCK_OFFSET_%d_%d", fi, fj);
                (void)GDALGetMetadataItem(hBand, szKey, "TIFF");
                snprintf(szKey, sizeof(szKey), "BLOCK_SIZE_%d_%d", fi, fj);
                (void)GDALGetMetadataItem(hBand, szKey, "TIFF");
            }
        }

        GDALClose(hDS);
    }

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/test.tar");

    return 0;
}