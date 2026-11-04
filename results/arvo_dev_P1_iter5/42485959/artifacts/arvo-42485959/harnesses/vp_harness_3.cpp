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
    // Keep the reference harness's byte-to-API mapping EXACTLY:
    // the whole (data,size) buffer is the FUZZER_FRIENDLY_ARCHIVE .tar,
    // and the dataset lives at /vsitar//vsimem/test.tar/in .
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        size, FALSE );
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Open exactly like the reference harness: same path, same read-only mode.
    // GA_ReadOnly + internal libtiff DEFER_STRILE_LOAD is required for the
    // IsBlockAvailable fast path that trusts tdir_count.
    GDALDatasetH hSrcDS = GDALOpen( "/vsitar//vsimem/test.tar/in", GA_ReadOnly );

    if( hSrcDS != NULL )
    {
        GDALDataset* poDS = reinterpret_cast<GDALDataset*>(hSrcDS);
        const int nBands = poDS->GetRasterCount();
        const int nXSize = poDS->GetRasterXSize();
        const int nYSize = poDS->GetRasterYSize();

        // H2: GTiffRasterBand::GetMetadataItem reaches IsBlockAvailable when
        // asked for BLOCK_OFFSET_i_j / BLOCK_SIZE_i_j in the TIFF domain.
        // The block index (i,j) must drive nBlockId up to the declared
        // tdir_count so that IsBlockAvailable indexes past the truncated
        // td_stripoffset / td_stripbytecount arrays.
        //
        // We want the fuzzer to be able to explore large block ids, so we
        // compute the number of blocks from the raster geometry but ALSO let
        // the fuzzer push the index beyond the real block grid by carving it
        // from the input tail (the bytes beyond the PoC container end up as
        // mutation surface).

        if( nBands >= 1 && nXSize > 0 && nYSize > 0 )
        {
            // Determine a reasonable upper bound on block indices to probe,
            // but intentionally probe a bit beyond so we hit the
            // tdir_count-trusting index path for large nBlockId.
            //
            // We don't know the block size from here directly; query via
            // the band metadata interface itself over a grid of (i,j).
            //
            // Cap total queries so the harness stays fast.
            long long baseIdx = 0;
            if( size >= 8 )
            {
                // carve a block-grid position preference from the input tail
                // so mutations vary which blocks get queried
                unsigned long long v = 0;
                for( int k = 0; k < 8 && (size_t)k < size; ++k )
                    v = (v << 8) | data[size - 1 - k];
                baseIdx = static_cast<long long>(v & 0xFFFF);
            }

            for( int iBand = 1; iBand <= nBands && iBand <= 4; ++iBand )
            {
                GDALRasterBand* poBand = poDS->GetRasterBand(iBand);
                if( poBand == NULL )
                    continue;

                int nBXS = 0, nBYS = 0;
                poBand->GetBlockSize(&nBXS, &nBYS);
                if( nBXS <= 0 ) nBXS = 1;
                if( nBYS <= 0 ) nBYS = 1;

                // number of blocks across / down of the real grid
                const int nBX = (nXSize + nBXS - 1) / nBXS;
                const int nBY = (nYSize + nBYS - 1) / nBYS;

                // Probe a modest window of (i,j) pairs. We intentionally
                // include indices at and just beyond the real grid edges,
                // plus a fuzzer-chosen base offset, to walk nBlockId up
                // toward tdir_count where the truncated array is indexed.
                const int maxI = (nBX < 64 ? nBX + 2 : 64);
                const int maxJ = (nBY < 64 ? nBY + 2 : 64);

                for( int j = 0; j < maxJ; ++j )
                {
                    for( int i = 0; i < maxI; ++i )
                    {
                        // offset block id by the fuzzer-chosen base to allow
                        // mutations to push toward the truncated-array region
                        long long ii = i + (baseIdx % (maxI > 0 ? maxI : 1));
                        long long jj = j;

                        char szName[64];

                        snprintf(szName, sizeof(szName),
                                 "BLOCK_OFFSET_%lld_%lld", ii, jj);
                        poBand->GetMetadataItem(szName, "TIFF");

                        snprintf(szName, sizeof(szName),
                                 "BLOCK_SIZE_%lld_%lld", ii, jj);
                        poBand->GetMetadataItem(szName, "TIFF");
                    }
                }

                // Also directly probe the raw sequential block index space,
                // which is another formatting IsBlockAvailable accepts and
                // which lets us scan nBlockId linearly toward tdir_count.
                const int nTotalBlocks = nBX * nBY;
                const int nScan = (nTotalBlocks < 4096 ? nTotalBlocks + 16 : 4096);
                for( int b = 0; b < nScan; ++b )
                {
                    const int gi = b % (nBX > 0 ? nBX : 1);
                    const int gj = b / (nBX > 0 ? nBX : 1);
                    char szName[64];
                    snprintf(szName, sizeof(szName),
                             "BLOCK_OFFSET_%d_%d", gi, gj);
                    poBand->GetMetadataItem(szName, "TIFF");
                    snprintf(szName, sizeof(szName),
                             "BLOCK_SIZE_%d_%d", gi, gj);
                    poBand->GetMetadataItem(szName, "TIFF");
                }
            }
        }

        GDALClose(hSrcDS);
    }

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/test.tar");

    return 0;
}