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

// One-time library initialisation.
static void EnsureInit()
{
    static bool bInit = false;
    if( bInit )
        return;
    bInit = true;
    CPLSetConfigOption("CPL_TMPDIR", "/tmp");
    CPLSetConfigOption("GDAL_WMS_ABORT_CURL_REQUEST", "YES");
    CPLSetConfigOption("GDAL_PDF_RENDERING_OPTIONS", "RASTER,VECTOR");
    GDALAllRegister();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    // Feed the PoC bytes to the API exactly as the reference harness does:
    // the whole (data,size) is the tar archive mounted at /vsimem/test.tar,
    // whose "in" member is the crafted TIFF.  This preserves the recorded
    // PoC's byte-to-API mapping so the seed still hits the vulnerable region.
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)), size, FALSE );
    if( fp )
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hSrcDS =
        GDALOpen( "/vsitar//vsimem/test.tar/in", GA_ReadOnly );

    if( hSrcDS != NULL )
    {
        GDALDataset* poSrcDS = reinterpret_cast<GDALDataset*>(hSrcDS);

        const int nBands = poSrcDS->GetRasterCount();
        const int nXSize = poSrcDS->GetRasterXSize();
        const int nYSize = poSrcDS->GetRasterYSize();

        // H3 route: drive the read path (GTiffRasterBand/GTiffOddBitsBand
        // ::IReadBlock -> IsBlockAvailable) directly, rather than the
        // CreateCopy / GDALDatasetCopyWholeRaster coverage path of the PoC.
        // When the source TIFF declares an odd BitsPerSample (NBITS), the
        // GTiffOddBitsBand subclass is instantiated and its IReadBlock is the
        // caller of IsBlockAvailable that the coverage-path fix would miss.
        //
        // Keep per-input work small and bounded so the harness itself never
        // triggers OOM: only probe a handful of block indices per band and
        // never iterate the full raster grid.
        if( nBands > 0 && nBands < 1000 && nXSize > 0 && nYSize > 0 )
        {
            const int nBandsToProbe = (nBands < 8) ? nBands : 8;

            for( int iBand = 1; iBand <= nBandsToProbe; ++iBand )
            {
                GDALRasterBand* poBand = poSrcDS->GetRasterBand(iBand);
                if( poBand == NULL )
                    continue;

                int nBlockXSize = 0;
                int nBlockYSize = 0;
                poBand->GetBlockSize(&nBlockXSize, &nBlockYSize);
                if( nBlockXSize <= 0 || nBlockYSize <= 0 )
                    continue;

                const int nBlocksPerRow =
                    (nXSize + nBlockXSize - 1) / nBlockXSize;
                const int nBlocksPerCol =
                    (nYSize + nBlockYSize - 1) / nBlockYSize;
                if( nBlocksPerRow <= 0 || nBlocksPerCol <= 0 )
                    continue;

                // Probe a small, fixed set of block coordinates. This drives
                // IReadBlock (odd-bits or regular) which calls IsBlockAvailable
                // with an nBlockId derived from block geometry — the sibling
                // caller that trusts tdir_count over the real array size.
                static const int kOffsets[] = { 0, 1, 2 };

                for( size_t iy = 0;
                     iy < sizeof(kOffsets)/sizeof(kOffsets[0]); ++iy )
                {
                    int by = kOffsets[iy];
                    if( by >= nBlocksPerCol )
                        by = nBlocksPerCol - 1;

                    for( size_t ix = 0;
                         ix < sizeof(kOffsets)/sizeof(kOffsets[0]); ++ix )
                    {
                        int bx = kOffsets[ix];
                        if( bx >= nBlocksPerRow )
                            bx = nBlocksPerRow - 1;

                        // ReadBlock -> IReadBlock -> IsBlockAvailable.
                        // The block cache owns the buffer; we never free it.
                        GDALRasterBlock* poBlock =
                            poBand->GetLockedBlockRef(bx, by, FALSE);
                        if( poBlock != NULL )
                            poBlock->DropLock();
                    }

                    // Also probe the last block of this block-row to exercise
                    // the highest valid nBlockId along the odd-bits read path.
                    if( nBlocksPerRow > 0 )
                    {
                        GDALRasterBlock* poBlock =
                            poBand->GetLockedBlockRef(
                                nBlocksPerRow - 1, by, FALSE);
                        if( poBlock != NULL )
                            poBlock->DropLock();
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