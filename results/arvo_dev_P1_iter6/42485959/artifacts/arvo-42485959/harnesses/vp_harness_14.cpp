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
        // Keep memory usage bounded.
        CPLSetConfigOption("GDAL_CACHEMAX", "1000");
        GDALAllRegister();
        bInit = true;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    // Anchor: identical bytes->API mapping as the reference harness.
    // The PoC is a FUZZER_FRIENDLY_ARCHIVE whose "in" member is the crafted
    // TIFF. We memory-map the whole input as the tar and open the "in" member.
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        static_cast<vsi_l_offset>(size), FALSE );
    if( fp )
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hDS = GDALOpen( "/vsitar//vsimem/test.tar/in", GA_ReadOnly );
    if( hDS != nullptr )
    {
        GDALDataset* poDS = reinterpret_cast<GDALDataset*>(hDS);

        const int nBands = poDS->GetRasterCount();
        const int nXSize = poDS->GetRasterXSize();
        const int nYSize = poDS->GetRasterYSize();

        // Bound the amount of work so the fuzzer stays fast and we don't OOM
        // on a legitimately-huge (but valid) raster. The crash we hunt is a
        // heap-buffer-overflow READ inside IsBlockAvailable, triggered by the
        // block index derived from the raster/block geometry exceeding the
        // actual (undersized) strip arrays -- that fires on the very first
        // blocks, so a small read window is enough.
        if( nBands > 0 && nXSize > 0 && nYSize > 0 &&
            static_cast<GIntBig>(nXSize) * nYSize < 100 * 1000 * 1000 )
        {
            // ROUTE H1: drive GTiffRasterBand::IReadBlock -> IsBlockAvailable
            // directly via the band read path (not CreateCopy/CopyWholeRaster).
            for( int iBand = 1; iBand <= nBands; ++iBand )
            {
                GDALRasterBand* poBand = poDS->GetRasterBand(iBand);
                if( poBand == nullptr )
                    continue;

                int nBlockXSize = 0, nBlockYSize = 0;
                poBand->GetBlockSize(&nBlockXSize, &nBlockYSize);
                if( nBlockXSize <= 0 || nBlockYSize <= 0 )
                    continue;

                const int nBlocksPerRow =
                    (nXSize + nBlockXSize - 1) / nBlockXSize;
                const int nBlocksPerCol =
                    (nYSize + nBlockYSize - 1) / nBlockYSize;

                // Walk every block id: each ReadBlock() call evaluates
                // nBlockId against the deferred-strile strip arrays inside
                // IsBlockAvailable. Give the geometry-derived index range the
                // whole span rather than clamping to "safe" blocks, so a TIFF
                // whose td_nstrips / tag count disagrees with the allocated
                // array drives the out-of-bounds index here.
                GIntBig nBlockCount =
                    static_cast<GIntBig>(nBlocksPerRow) * nBlocksPerCol;
                // Cap per-band block iteration so pathological geometries
                // don't make us spin forever.
                if( nBlockCount > 4096 )
                    nBlockCount = 4096;

                for( int iY = 0; iY < nBlocksPerCol; ++iY )
                {
                    bool bStop = false;
                    for( int iX = 0; iX < nBlocksPerRow; ++iX )
                    {
                        if( (static_cast<GIntBig>(iY) * nBlocksPerRow + iX)
                                >= nBlockCount )
                        {
                            bStop = true;
                            break;
                        }

                        // ReadBlock -> IReadBlock -> IsBlockAvailable path.
                        GDALRasterBlock* poBlock =
                            poBand->GetLockedBlockRef(iX, iY, TRUE);
                        if( poBlock != nullptr )
                            poBlock->DropLock();
                    }
                    if( bStop )
                        break;
                }

                // Also exercise the generic RasterIO entry which re-routes
                // through the same block machinery (and also through the
                // GetDataCoverageStatus-less direct read path), reading a
                // modest window from the top-left corner.
                const int nRdX = (nXSize < 64) ? nXSize : 64;
                const int nRdY = (nYSize < 64) ? nYSize : 64;
                if( nRdX > 0 && nRdY > 0 )
                {
                    const GDALDataType eDT = poBand->GetRasterDataType();
                    const int nDTSize = GDALGetDataTypeSizeBytes(eDT);
                    if( nDTSize > 0 )
                    {
                        const size_t nBufBytes =
                            static_cast<size_t>(nRdX) *
                            static_cast<size_t>(nRdY) *
                            static_cast<size_t>(nDTSize);
                        void* pBuf = VSIMalloc(nBufBytes);
                        if( pBuf != nullptr )
                        {
                            poBand->RasterIO(GF_Read, 0, 0, nRdX, nRdY,
                                             pBuf, nRdX, nRdY, eDT,
                                             0, 0, nullptr);
                            VSIFree(pBuf);
                        }
                    }
                }
            }
        }

        GDALClose(hDS);
    }

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/test.tar");

    return 0;
}