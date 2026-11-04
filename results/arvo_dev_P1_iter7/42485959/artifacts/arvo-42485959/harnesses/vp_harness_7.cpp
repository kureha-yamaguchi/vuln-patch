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

static void EnsureInit()
{
    static bool bInit = false;
    if( !bInit )
    {
        CPLSetConfigOption("GDAL_DATA", "/tmp");
        CPLSetConfigOption("CPL_TMPDIR", "/tmp");
        CPLSetConfigOption("DISABLE_OPEN_REAL_NETCDF_FILES", "YES");
        CPLSetConfigOption("GDAL_PDF_RENDERING_OPTIONS", "RASTER,VECTOR");
        CPLSetConfigOption("GDAL_WMS_ABORT_CURL_REQUEST", "YES");
        GDALAllRegister();
        bInit = true;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    // Keep the reference harness's byte-to-API mapping EXACTLY:
    // the whole (data,size) buffer is a FUZZER_FRIENDLY_ARCHIVE tar that
    // GDAL opens through /vsitar//vsimem/test.tar/in .
    VSILFILE* fp = VSIFileFromMemBuffer( "/vsimem/test.tar",
            reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)), size, FALSE );
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hSrcDS = GDALOpen( "/vsitar//vsimem/test.tar/in", GA_ReadOnly );
    if( hSrcDS != NULL )
    {
        GDALDataset* poSrcDS = reinterpret_cast<GDALDataset*>(hSrcDS);

        const int nBands = poSrcDS->GetRasterCount();
        const int nXSize = poSrcDS->GetRasterXSize();
        const int nYSize = poSrcDS->GetRasterYSize();

        // Guard against pathological sizes so the harness itself stays
        // fast and does not OOM: the vulnerable IsBlockAvailable overflow
        // triggers on the FIRST available block, so we only need to touch
        // a small bounded set of blocks per band. We deliberately do NOT
        // clamp block indices derived from the file geometry -- the bug is
        // reached by reading any block whose nBlockId is valid vs the
        // declared tdir_count but past the actually-allocated strile array.
        if( nBands > 0 && nXSize > 0 && nYSize > 0 &&
            nXSize <= 1000000 && nYSize <= 1000000 )
        {
            // H3 route: drive the ODD-BITS band read path
            // (GTiffOddBitsBand::IReadBlock -> IsBlockAvailable) as well as
            // the generic IReadBlock path. ReadBlock() dispatches on the
            // band's virtual IReadBlock, so for files with non-byte
            // BitsPerSample (NBITS) this reaches GTiffOddBitsBand::IReadBlock.
            const int nBandsToTouch = (nBands < 8) ? nBands : 8;

            for( int iBand = 1; iBand <= nBandsToTouch; ++iBand )
            {
                GDALRasterBand* poBand = poSrcDS->GetRasterBand(iBand);
                if( poBand == NULL )
                    continue;

                int nBXS = 0, nBYS = 0;
                poBand->GetBlockSize(&nBXS, &nBYS);
                if( nBXS <= 0 || nBYS <= 0 )
                    continue;

                const int nBlocksPerRow = (nXSize + nBXS - 1) / nBXS;
                const int nBlocksPerCol = (nYSize + nBYS - 1) / nBYS;
                if( nBlocksPerRow <= 0 || nBlocksPerCol <= 0 )
                    continue;

                // Allocate one block buffer.
                GDALDataType eDT = poBand->GetRasterDataType();
                int nDTSize = GDALGetDataTypeSizeBytes(eDT);
                if( nDTSize <= 0 )
                    nDTSize = 1;
                const size_t nBufSize =
                    static_cast<size_t>(nBXS) * nBYS * nDTSize;
                if( nBufSize == 0 || nBufSize > 64 * 1024 * 1024 )
                    continue;

                void* pBuf = VSIMalloc(nBufSize);
                if( pBuf == NULL )
                    continue;

                // Touch a small, bounded number of blocks. The overflow
                // happens inside IsBlockAvailable when the first available
                // block index is validated against the declared tdir_count
                // but indexes past the actual strile allocation; touching the
                // first few blocks (including last-row/last-col corners) is
                // enough to hit it while keeping per-input work tiny.
                const int nMaxBlk = 4;
                int xidx[5];
                int yidx[5];
                int nX = 0, nY = 0;
                xidx[nX++] = 0;
                if( nBlocksPerRow > 1 ) xidx[nX++] = nBlocksPerRow - 1;
                yidx[nY++] = 0;
                if( nBlocksPerCol > 1 ) yidx[nY++] = nBlocksPerCol - 1;

                int nTouched = 0;
                for( int yi = 0; yi < nY && nTouched < nMaxBlk; ++yi )
                {
                    for( int xi = 0; xi < nX && nTouched < nMaxBlk; ++xi )
                    {
                        // ReadBlock -> IReadBlock (odd-bits or generic)
                        // -> IsBlockAvailable along the H3 route.
                        poBand->ReadBlock(xidx[xi], yidx[yi], pBuf);
                        ++nTouched;
                    }
                }

                VSIFree(pBuf);
            }
        }

        GDALClose(hSrcDS);
    }

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/test.tar");

    return 0;
}