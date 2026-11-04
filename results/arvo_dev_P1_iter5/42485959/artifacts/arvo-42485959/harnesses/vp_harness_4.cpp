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
    // Keep the EXACT byte-to-API mapping of the reference harness:
    // the whole (data,size) buffer is a FUZZER_FRIENDLY_ARCHIVE tar that
    // the recorded PoC relies on. We mount it under /vsimem/test.tar and
    // open the contained "in" member as a TIFF via /vsitar.
    static bool bFirst = true;
    if( bFirst )
    {
        bFirst = false;
        // library already registered in LLVMFuzzerInitialize
    }

    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        size, FALSE );
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Open the source dataset exactly as the reference harness does.
    GDALDatasetH hSrcDS =
        GDALOpen( "/vsitar//vsimem/test.tar/in", GA_ReadOnly );

    if( hSrcDS != NULL )
    {
        GDALDataset* poSrcDS = reinterpret_cast<GDALDataset*>(hSrcDS);

        const int nBands = poSrcDS->GetRasterCount();
        const int nXSize = poSrcDS->GetRasterXSize();
        const int nYSize = poSrcDS->GetRasterYSize();

        // Guard against absurd dimensions so the harness stays fast, but do
        // NOT clamp the block-id range we query — that range is the field we
        // want the fuzzer to push past the truncated strile arrays.
        if( nBands >= 1 && nBands <= 16 &&
            nXSize > 0 && nYSize > 0 &&
            static_cast<int64_t>(nXSize) * nYSize < (1LL << 34) )
        {
            for( int iBand = 1; iBand <= nBands; ++iBand )
            {
                GDALRasterBand* poBand = poSrcDS->GetRasterBand(iBand);
                if( poBand == NULL )
                    continue;

                int nBlockXSize = 0, nBlockYSize = 0;
                poBand->GetBlockSize(&nBlockXSize, &nBlockYSize);
                if( nBlockXSize <= 0 || nBlockYSize <= 0 )
                    continue;

                const int nBlocksPerRow =
                    (nXSize + nBlockXSize - 1) / nBlockXSize;
                const int nBlocksPerCol =
                    (nYSize + nBlockYSize - 1) / nBlockYSize;

                // The GetMetadataItem(BLOCK_OFFSET_i_j / BLOCK_SIZE_i_j,
                // "TIFF") path calls GTiffDataset::IsBlockAvailable with a
                // block id derived from (i,j). IsBlockAvailable trusts that
                // the strile arrays hold tdir_count entries; if libtiff
                // truncated them (H2 root cause), indexing up to tdir_count
                // reads past the allocation. Drive the whole legal block
                // grid, plus a few ids past the grid (fuzzer may have shrunk
                // the strile arrays relative to tdir_count).
                const int nExtraCols = 2;
                const int nExtraRows = 2;

                // Cap total queries to keep per-input work bounded/fast.
                const long nMaxQueries = 200000;
                long nQueries = 0;

                for( int j = 0;
                     j < nBlocksPerCol + nExtraRows && nQueries < nMaxQueries;
                     ++j )
                {
                    for( int i = 0;
                         i < nBlocksPerRow + nExtraCols &&
                             nQueries < nMaxQueries;
                         ++i )
                    {
                        char szKey[64];

                        snprintf(szKey, sizeof(szKey),
                                 "BLOCK_OFFSET_%d_%d", i, j);
                        (void) poBand->GetMetadataItem(szKey, "TIFF");

                        snprintf(szKey, sizeof(szKey),
                                 "BLOCK_SIZE_%d_%d", i, j);
                        (void) poBand->GetMetadataItem(szKey, "TIFF");

                        nQueries += 2;
                    }
                }

                // Also query a handful of block ids carved directly from the
                // fuzz bytes, so the fuzzer can steer the block id independent
                // of the (correct) raster geometry — this reaches the same
                // IsBlockAvailable index path for ids the geometry would not
                // normally produce.
                if( size >= 4 )
                {
                    for( size_t k = 0;
                         k + 4 <= size && k < 64 && nQueries < nMaxQueries;
                         k += 4 )
                    {
                        unsigned int rawi =
                            (static_cast<unsigned int>(data[k]) ) |
                            (static_cast<unsigned int>(data[k + 1]) << 8);
                        unsigned int rawj =
                            (static_cast<unsigned int>(data[k + 2]) ) |
                            (static_cast<unsigned int>(data[k + 3]) << 8);

                        int qi = static_cast<int>(rawi & 0x7fff);
                        int qj = static_cast<int>(rawj & 0x7fff);

                        char szKey[64];
                        snprintf(szKey, sizeof(szKey),
                                 "BLOCK_OFFSET_%d_%d", qi, qj);
                        (void) poBand->GetMetadataItem(szKey, "TIFF");

                        snprintf(szKey, sizeof(szKey),
                                 "BLOCK_SIZE_%d_%d", qi, qj);
                        (void) poBand->GetMetadataItem(szKey, "TIFF");

                        nQueries += 2;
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