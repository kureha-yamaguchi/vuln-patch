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

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // Keep the EXACT byte-to-API mapping of the reference harness:
    // the whole (data,size) buffer is the FUZZER_FRIENDLY_ARCHIVE tar
    // written to /vsimem/test.tar, and the TIFF we want is "/in" inside it.
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        size, FALSE );
    if( fp != NULL )
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Open the inner TIFF exactly as the reference harness does, GA_ReadOnly,
    // so the DEFER_STRILE_LOAD / td_stripoffset_entry path in IsBlockAvailable
    // is taken.
    GDALDatasetH hSrcDS = GDALOpen( "/vsitar//vsimem/test.tar/in", GA_ReadOnly );
    if( hSrcDS != NULL )
    {
        const int nBands = GDALGetRasterCount(hSrcDS);
        const int nXSize = GDALGetRasterXSize(hSrcDS);
        const int nYSize = GDALGetRasterYSize(hSrcDS);

        if( nBands > 0 && nXSize > 0 && nYSize > 0 )
        {
            // Limit how many bands we probe to keep per-input work small.
            const int nBandsToProbe = (nBands > 4) ? 4 : nBands;

            for( int iBand = 1; iBand <= nBandsToProbe; ++iBand )
            {
                GDALRasterBandH hBand = GDALGetRasterBand(hSrcDS, iBand);
                if( hBand == NULL )
                    continue;

                int nBXSize = 0, nBYSize = 0;
                GDALGetBlockSize(hBand, &nBXSize, &nBYSize);
                if( nBXSize <= 0 || nBYSize <= 0 )
                    continue;

                // Number of blocks in each direction.
                const int nBlocksPerRow = (nXSize + nBXSize - 1) / nBXSize;
                const int nBlocksPerCol = (nYSize + nBYSize - 1) / nBYSize;

                // Cap the enumeration so we don't spin on huge declared sizes,
                // but still exercise block ids up to and beyond the real count.
                int nColsToProbe = nBlocksPerRow;
                int nRowsToProbe = nBlocksPerCol;
                if( nColsToProbe > 64 ) nColsToProbe = 64;
                if( nRowsToProbe > 64 ) nRowsToProbe = 64;
                if( nColsToProbe < 1 ) nColsToProbe = 1;
                if( nRowsToProbe < 1 ) nRowsToProbe = 1;

                for( int iY = 0; iY < nRowsToProbe; ++iY )
                {
                    for( int iX = 0; iX < nColsToProbe; ++iX )
                    {
                        char szKey[64];

                        // H2 route: GTiffRasterBand::GetMetadataItem for
                        // BLOCK_OFFSET_x_y and BLOCK_SIZE_x_y in the TIFF
                        // domain calls poGDS->IsBlockAvailable(nBlockId,...)
                        // with a block id derived from x,y -> same unchecked
                        // td_stripoffset/td_stripbytecount index path.
                        snprintf(szKey, sizeof(szKey),
                                 "BLOCK_OFFSET_%d_%d", iX, iY);
                        GDALGetMetadataItem(hBand, szKey, "TIFF");

                        snprintf(szKey, sizeof(szKey),
                                 "BLOCK_SIZE_%d_%d", iX, iY);
                        GDALGetMetadataItem(hBand, szKey, "TIFF");
                    }
                }
            }

            // Carve a couple of explicit, fuzzer-controlled block indices from
            // the input tail and probe them too, so the fuzzer can push block
            // ids past the real strile array count (the stated violation),
            // not just the geometry-derived ones.
            if( size >= 8 )
            {
                unsigned int rawX =
                    (static_cast<unsigned>(data[size - 4]) << 8) |
                     static_cast<unsigned>(data[size - 3]);
                unsigned int rawY =
                    (static_cast<unsigned>(data[size - 2]) << 8) |
                     static_cast<unsigned>(data[size - 1]);

                GDALRasterBandH hBand = GDALGetRasterBand(hSrcDS, 1);
                if( hBand != NULL )
                {
                    char szKey[64];
                    snprintf(szKey, sizeof(szKey),
                             "BLOCK_OFFSET_%u_%u", rawX & 0xFFFF, rawY & 0xFFFF);
                    GDALGetMetadataItem(hBand, szKey, "TIFF");

                    snprintf(szKey, sizeof(szKey),
                             "BLOCK_SIZE_%u_%u", rawX & 0xFFFF, rawY & 0xFFFF);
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