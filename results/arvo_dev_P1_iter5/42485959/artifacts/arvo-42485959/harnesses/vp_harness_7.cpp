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
    if( size == 0 )
        return 0;

    // Feed the PoC bytes to the API exactly as the reference harness does:
    // wrap the whole (data,size) buffer as an in-memory tar, then open the
    // "in" member through /vsitar. This keeps the recorded PoC a valid seed:
    // the GDALOpen path runs ScanDirectories (the allocation site) and builds
    // the GTiffDataset with the truncated/oversized strile arrays.
    VSILFILE* fp = VSIFileFromMemBuffer( "/vsimem/test.tar",
            reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
            size, FALSE );
    if( fp != NULL )
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hSrcDS = GDALOpen( "/vsitar//vsimem/test.tar/in", GA_ReadOnly );
    if( hSrcDS != NULL )
    {
        GDALDataset* poSrcDS = reinterpret_cast<GDALDataset*>(hSrcDS);

        const int nBands = poSrcDS->GetRasterCount();
        const int nXSize = poSrcDS->GetRasterXSize();
        const int nYSize = poSrcDS->GetRasterYSize();

        // H2: GTiffRasterBand::GetMetadataItem for BLOCK_OFFSET_* / BLOCK_SIZE_*
        // keys calls poGDS->IsBlockAvailable(nBlockId, ...) with a block id
        // derived from the key string. This drives the same tdir_count-trusting
        // index path as the PoC, but through GDALGetMetadataItem instead of the
        // CreateCopy coverage scan. We let the fuzz bytes steer which block ids
        // we probe (so the id range is not clamped to "safe" values).

        if( nBands > 0 && nXSize > 0 && nYSize > 0 )
        {
            // Carve a handful of candidate block indices from the tail of the
            // fuzz input. These become the i/j indices in BLOCK_OFFSET_i_j etc.
            // We also always probe a few deterministic ids near the declared
            // raster dimensions, where nBlockId can exceed the truncated array.
            const size_t nTail = size;
            const uint8_t* tail = data;

            // Derive some unsigned ints from fuzz bytes for the block indices.
            unsigned carved[6];
            for( int k = 0; k < 6; ++k )
            {
                unsigned v = 0;
                for( int b = 0; b < 4; ++b )
                {
                    size_t off = nTail - 1 - (size_t)(k * 4 + b);
                    if( off < nTail )
                        v = (v << 8) | tail[off];
                }
                carved[k] = v;
            }

            // Query up to the first couple of bands to keep it fast.
            int nBandsToProbe = nBands < 2 ? nBands : 2;
            for( int iBand = 1; iBand <= nBandsToProbe; ++iBand )
            {
                GDALRasterBandH hBand = GDALGetRasterBand(hSrcDS, iBand);
                if( hBand == NULL )
                    continue;

                char szKey[64];

                // Deterministic ids: 0, and values at/around the raster extent
                // in block units. These are the ones most likely to overshoot a
                // truncated strile array.
                const unsigned detIds[] = {
                    0u,
                    (unsigned)nYSize,
                    (unsigned)(nYSize > 0 ? nYSize - 1 : 0),
                    (unsigned)nXSize,
                    0x7fffffffu
                };

                for( size_t d = 0; d < sizeof(detIds)/sizeof(detIds[0]); ++d )
                {
                    snprintf(szKey, sizeof(szKey), "BLOCK_OFFSET_0_%u", detIds[d]);
                    GDALGetMetadataItem(hBand, szKey, "TIFF");
                    snprintf(szKey, sizeof(szKey), "BLOCK_SIZE_0_%u", detIds[d]);
                    GDALGetMetadataItem(hBand, szKey, "TIFF");
                    snprintf(szKey, sizeof(szKey), "BLOCK_OFFSET_%u_0", detIds[d]);
                    GDALGetMetadataItem(hBand, szKey, "TIFF");
                    snprintf(szKey, sizeof(szKey), "BLOCK_SIZE_%u_0", detIds[d]);
                    GDALGetMetadataItem(hBand, szKey, "TIFF");
                }

                // Fuzz-controlled ids: give libFuzzer the full range so it can
                // mutate the block index that drives IsBlockAvailable.
                for( int k = 0; k < 6; ++k )
                {
                    unsigned xi = carved[k] % 0x100000u;
                    unsigned yi = carved[(k + 3) % 6] % 0x100000u;
                    snprintf(szKey, sizeof(szKey),
                             "BLOCK_OFFSET_%u_%u", xi, yi);
                    GDALGetMetadataItem(hBand, szKey, "TIFF");
                    snprintf(szKey, sizeof(szKey),
                             "BLOCK_SIZE_%u_%u", xi, yi);
                    GDALGetMetadataItem(hBand, szKey, "TIFF");
                }

                // Also exercise the single-index form that some drivers accept.
                snprintf(szKey, sizeof(szKey), "BLOCK_OFFSET_%u",
                         carved[0] % 0x100000u);
                GDALGetMetadataItem(hBand, szKey, "TIFF");
                snprintf(szKey, sizeof(szKey), "BLOCK_SIZE_%u",
                         carved[1] % 0x100000u);
                GDALGetMetadataItem(hBand, szKey, "TIFF");
            }
        }

        GDALClose(hSrcDS);
    }

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/test.tar");

    return 0;
}