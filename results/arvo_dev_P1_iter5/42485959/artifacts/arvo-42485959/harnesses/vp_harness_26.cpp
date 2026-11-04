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
    // Feed the raw bytes to the tar container EXACTLY as the reference
    // harness does. The recorded PoC is a FUZZER_FRIENDLY_ARCHIVE holding
    // an "in" member (the malformed GeoTIFF with oversized StripOffsets /
    // StripByteCounts tdir_count) and optionally a "cmd.txt".
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        static_cast<vsi_l_offset>(size), FALSE);
    if( fp != nullptr )
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Open the source raster the SAME way the reference harness does, so the
    // PoC parses into the same corrupted GTiff state (DEFER_STRILE_LOAD,
    // GA_ReadOnly, truncated strile arrays vs tdir_count).
    GDALDatasetH hSrcDS = GDALOpen( "/vsitar//vsimem/test.tar/in", GA_ReadOnly );

    if( hSrcDS != nullptr )
    {
        // ---- NEW ROUTE (H2): GTiffRasterBand::GetMetadataItem ----
        // GetMetadataItem for BLOCK_OFFSET_i_j / BLOCK_SIZE_i_j in the TIFF
        // domain calls IsBlockAvailable with a block id derived from the i,j
        // indices, trusting td_stripoffset/td_stripbytecount array sizes.
        // This is a different public entry (GDALGetMetadataItem) into the same
        // unchecked index path than the CreateCopy coverage scan of the PoC.
        const int nBands = GDALGetRasterCount(hSrcDS);
        const int nXSize = GDALGetRasterXSize(hSrcDS);
        const int nYSize = GDALGetRasterYSize(hSrcDS);

        if( nBands > 0 )
        {
            // Carve block-index selectors from the END of the fuzz input so
            // that libFuzzer can freely vary which (i,j) block id is probed,
            // WITHOUT disturbing the tar/GeoTIFF bytes at the front.
            unsigned int iSel = 0, jSel = 0, bSel = 0;
            if( size >= 12 )
            {
                const uint8_t* tail = data + size - 12;
                memcpy(&iSel, tail + 0, 4);
                memcpy(&jSel, tail + 4, 4);
                memcpy(&bSel, tail + 8, 4);
            }

            int nBandToQuery = (nBands > 0)
                ? static_cast<int>(1 + (bSel % static_cast<unsigned>(nBands)))
                : 1;

            GDALRasterBandH hBand = GDALGetRasterBand(hSrcDS, nBandToQuery);
            if( hBand != nullptr )
            {
                int nBXSize = 0, nBYSize = 0;
                GDALGetBlockSize(hBand, &nBXSize, &nBYSize);

                // Compute a plausible range of block grid dimensions, but do
                // NOT clamp the queried index to it: give the fuzzer the whole
                // 32-bit range so it can drive an out-of-grid / oversized block
                // id into IsBlockAvailable's tdir_count-trusting index path.
                int nBlocksPerRow = 1;
                int nBlocksPerCol = 1;
                if( nBXSize > 0 )
                    nBlocksPerRow = (nXSize + nBXSize - 1) / nBXSize;
                if( nBYSize > 0 )
                    nBlocksPerCol = (nYSize + nBYSize - 1) / nBYSize;
                if( nBlocksPerRow < 1 ) nBlocksPerRow = 1;
                if( nBlocksPerCol < 1 ) nBlocksPerCol = 1;

                // Spread the fuzz-selected indices across a window a bit wider
                // than the real grid so both in-bounds and just-past-bounds
                // block ids get exercised.
                unsigned int iBound = static_cast<unsigned>(nBlocksPerRow) + 4U;
                unsigned int jBound = static_cast<unsigned>(nBlocksPerCol) + 4U;
                unsigned int iIdx = iSel % iBound;
                unsigned int jIdx = jSel % jBound;

                char szKey[64];

                snprintf(szKey, sizeof(szKey), "BLOCK_OFFSET_%u_%u", iIdx, jIdx);
                GDALGetMetadataItem(hBand, szKey, "TIFF");

                snprintf(szKey, sizeof(szKey), "BLOCK_SIZE_%u_%u", iIdx, jIdx);
                GDALGetMetadataItem(hBand, szKey, "TIFF");

                // Also probe the raw-selected indices directly (no modulo),
                // letting large declared tdir_count grids be walked by the
                // fuzzer-chosen indices.
                snprintf(szKey, sizeof(szKey), "BLOCK_OFFSET_%u_%u",
                         iSel % 4096U, jSel % 4096U);
                GDALGetMetadataItem(hBand, szKey, "TIFF");

                snprintf(szKey, sizeof(szKey), "BLOCK_SIZE_%u_%u",
                         iSel % 4096U, jSel % 4096U);
                GDALGetMetadataItem(hBand, szKey, "TIFF");

                // Sweep a handful of low block ids too, so the common case of a
                // grid whose declared count exceeds the truncated strile array
                // is reliably walked past its real allocation.
                for( unsigned int j = 0; j < jBound && j < 8U; ++j )
                {
                    for( unsigned int ii = 0; ii < iBound && ii < 8U; ++ii )
                    {
                        snprintf(szKey, sizeof(szKey),
                                 "BLOCK_OFFSET_%u_%u", ii, j);
                        GDALGetMetadataItem(hBand, szKey, "TIFF");
                        snprintf(szKey, sizeof(szKey),
                                 "BLOCK_SIZE_%u_%u", ii, j);
                        GDALGetMetadataItem(hBand, szKey, "TIFF");
                    }
                }
            }
        }

        GDALClose(hSrcDS);
    }

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/test.tar");

    return 0;
}