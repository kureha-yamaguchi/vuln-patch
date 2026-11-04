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

    // Keep the reference harness byte-to-API mapping EXACTLY: the input is a
    // FUZZER_FRIENDLY_ARCHIVE tar containing a member "in" (the source TIFF)
    // and optionally "cmd.txt". We mount it as /vsimem/test.tar and read the
    // "in" member through /vsitar.
    VSILFILE* fp = VSIFileFromMemBuffer( "/vsimem/test.tar",
            reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)), size, FALSE );
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // --- NEW ROUTE: open the source directly as a GTiff, instantiate its
    //     bands (which may be GTiffOddBitsBand when NBITS/odd sample format is
    //     set), and drive the block-read path -> IsBlockAvailable (H3).
    //     This exercises GTiffOddBitsBand::IReadBlock / GTiffRasterBand::IReadBlock
    //     which the createcopy coverage path does not take, and also the
    //     per-band GetMetadataItem(BLOCK_OFFSET) route into IsBlockAvailable.
    GDALDatasetH hSrcDS = GDALOpen( "/vsitar//vsimem/test.tar/in", GA_ReadOnly );
    if( hSrcDS != NULL )
    {
        GDALDataset* poSrcDS = reinterpret_cast<GDALDataset*>(hSrcDS);

        const int nBands = poSrcDS->GetRasterCount();
        const int nXSize = poSrcDS->GetRasterXSize();
        const int nYSize = poSrcDS->GetRasterYSize();

        // Guard against absurd dimensions to keep per-input work bounded, but
        // do NOT clamp block indices to "safe" values — we want the full range
        // of block IDs so a declared-count-exceeds-allocation TIFF can index
        // past the strile arrays inside IsBlockAvailable.
        if( nBands > 0 && nXSize > 0 && nYSize > 0 &&
            static_cast<int64_t>(nXSize) * nYSize < 64LL * 1024 * 1024 )
        {
            for( int iBand = 1; iBand <= nBands && iBand <= 8; ++iBand )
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

                // Route A: ReadBlock on every block. For odd-bits bands this
                // dispatches to GTiffOddBitsBand::IReadBlock which calls
                // IsBlockAvailable with an nBlockId derived from block geometry.
                for( int iY = 0; iY < nBlocksPerCol && iY < 4096; ++iY )
                {
                    for( int iX = 0; iX < nBlocksPerRow && iX < 4096; ++iX )
                    {
                        GDALRasterBlock* poBlk = poBand->GetLockedBlockRef(iX, iY, TRUE);
                        if( poBlk != NULL )
                            poBlk->DropLock();
                    }
                }

                // Route B: coverage status query -> IGetDataCoverageStatus ->
                // IsBlockAvailable over the whole band extent (the PoC frame).
                poBand->GetDataCoverageStatus(0, 0, nXSize, nYSize, 0, NULL);
            }
        }

        GDALClose(hSrcDS);
    }

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/test.tar");

    return 0;
}