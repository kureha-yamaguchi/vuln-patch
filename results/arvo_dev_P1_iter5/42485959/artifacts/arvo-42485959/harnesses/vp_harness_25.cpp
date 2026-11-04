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
    // Keep the reference harness's byte-to-API mapping intact: the whole
    // (data,size) buffer becomes the in-memory tar that the GDAL /vsitar
    // layer parses, and the "in" member is opened as a GeoTIFF read-only.
    // This is exactly what makes the recorded PoC a valid seed.
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        size, FALSE );
    if( fp == nullptr )
        return 0;
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hSrcDS = GDALOpen( "/vsitar//vsimem/test.tar/in", GA_ReadOnly );
    if( hSrcDS != nullptr )
    {
        const int nBands = GDALGetRasterCount(hSrcDS);
        const int nXSize = GDALGetRasterXSize(hSrcDS);
        const int nYSize = GDALGetRasterYSize(hSrcDS);

        if( nBands > 0 && nXSize > 0 && nYSize > 0 )
        {
            // Carve a block index pair from the tail of the fuzz input so
            // libFuzzer controls the block id passed into IsBlockAvailable
            // via the BLOCK_OFFSET_i_j / BLOCK_SIZE_i_j metadata keys.
            // Do NOT clamp these to "safe" values: the whole point is to
            // probe the tdir_count-trusting index path with arbitrary ids.
            unsigned ix = 0, iy = 0;
            if( size >= 8 )
            {
                ix = (static_cast<unsigned>(data[size - 4]) << 8) |
                      static_cast<unsigned>(data[size - 3]);
                iy = (static_cast<unsigned>(data[size - 2]) << 8) |
                      static_cast<unsigned>(data[size - 1]);
            }

            // Query the first band (and a couple more if present) for the
            // block-offset / block-size metadata items. GTiffRasterBand::
            // GetMetadataItem parses the i_j suffix, computes a block id and
            // calls poGDS->IsBlockAvailable(nBlockId,...) -- the same
            // unchecked td_stripoffset/td_stripbytecount index path as the
            // CreateCopy coverage scan the PoC originally hit, reached here
            // through a completely different public entry point.
            const int nBandsToProbe = (nBands < 3) ? nBands : 3;
            for( int iBand = 1; iBand <= nBandsToProbe; ++iBand )
            {
                GDALRasterBandH hBand = GDALGetRasterBand(hSrcDS, iBand);
                if( hBand == nullptr )
                    continue;

                char szKey[64];

                // Fuzzer-controlled block id.
                snprintf(szKey, sizeof(szKey), "BLOCK_OFFSET_%u_%u", ix, iy);
                GDALGetMetadataItem(hBand, szKey, "TIFF");

                snprintf(szKey, sizeof(szKey), "BLOCK_SIZE_%u_%u", ix, iy);
                GDALGetMetadataItem(hBand, szKey, "TIFF");

                // Also probe a derived id near the declared block grid edge,
                // where a tdir_count/td_nstrips mismatch is most exposed.
                int nBXSize = 0, nBYSize = 0;
                GDALGetBlockSize(hBand, &nBXSize, &nBYSize);
                if( nBXSize > 0 && nBYSize > 0 )
                {
                    const unsigned nBlocksPerRow =
                        static_cast<unsigned>((nXSize + nBXSize - 1) / nBXSize);
                    const unsigned nBlocksPerCol =
                        static_cast<unsigned>((nYSize + nBYSize - 1) / nBYSize);

                    // one-past-the-last block (edge of the declared grid)
                    snprintf(szKey, sizeof(szKey), "BLOCK_OFFSET_%u_%u",
                             nBlocksPerRow, nBlocksPerCol);
                    GDALGetMetadataItem(hBand, szKey, "TIFF");

                    snprintf(szKey, sizeof(szKey), "BLOCK_SIZE_%u_%u",
                             nBlocksPerRow ? nBlocksPerRow - 1 : 0,
                             nBlocksPerCol ? nBlocksPerCol - 1 : 0);
                    GDALGetMetadataItem(hBand, szKey, "TIFF");
                }
            }
        }

        GDALClose(hSrcDS);
    }

    CPLPopErrorHandler();
    VSIUnlink("/vsimem/test.tar");
    return 0;
}