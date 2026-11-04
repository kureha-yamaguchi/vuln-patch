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

    // Keep the reference harness byte->API mapping EXACTLY: the whole (data,size)
    // buffer becomes the FUZZER_FRIENDLY_ARCHIVE tar at /vsimem/test.tar, and the
    // crafted TIFF lives at the member "in".  We do NOT own the buffer (FALSE).
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        static_cast<vsi_l_offset>(size), FALSE );
    if( fp == NULL )
        return 0;
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Open the same source dataset the reference harness copies from, but drive
    // it through the READ path (GTiffRasterBand::IReadBlock -> IsBlockAvailable)
    // instead of CreateCopy -> CopyWholeRaster.  This is the H1 route.
    GDALDatasetH hDS = GDALOpen( "/vsitar//vsimem/test.tar/in", GA_ReadOnly );
    if( hDS != NULL )
    {
        GDALDataset* poDS = reinterpret_cast<GDALDataset*>(hDS);

        const int nBands = poDS->GetRasterCount();
        const int nXSize = poDS->GetRasterXSize();
        const int nYSize = poDS->GetRasterYSize();

        // Guard against absurd dimensions so we don't spin forever, but do NOT
        // clamp the controlling fields that feed nBlockId: we iterate every
        // block index the dataset advertises, which is exactly how the deferred
        // strile arrays get indexed by nBlockId in IsBlockAvailable.
        if( nBands > 0 && nXSize > 0 && nYSize > 0 &&
            static_cast<GIntBig>(nXSize) * nYSize < 100LL * 1000 * 1000 )
        {
            for( int iBand = 1; iBand <= nBands && iBand <= 8; ++iBand )
            {
                GDALRasterBand* poBand = poDS->GetRasterBand(iBand);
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

                // First, drive IGetDataCoverageStatus which calls IsBlockAvailable
                // directly (same site reached by the PoC but via the READ band
                // object, not CopyWholeRaster).  This is real work done before any
                // block read, so on the fixed build the loop below still runs.
                double dfDataPct = 0.0;
                poBand->GetDataCoverageStatus(
                    0, 0, nXSize, nYSize, 0, &dfDataPct);

                // Then exercise GTiffRasterBand::IReadBlock for every block id,
                // which is the H1 route into IsBlockAvailable (indexing the
                // possibly-undersized deferred strip arrays by nBlockId).
                for( int iY = 0; iY < nBlocksPerCol; ++iY )
                {
                    for( int iX = 0; iX < nBlocksPerRow; ++iX )
                    {
                        GDALRasterBlock* poBlock =
                            poBand->GetLockedBlockRef(iX, iY, FALSE);
                        if( poBlock != NULL )
                        {
                            poBlock->DropLock();
                            poBlock->FlushBlock();
                        }
                    }
                }
            }

            // Also exercise the generic RasterIO read path over the whole image
            // on band 1, which internally pulls blocks through IReadBlock as well
            // (a second, different call route into the same region).
            {
                GDALRasterBand* poBand = poDS->GetRasterBand(1);
                if( poBand != NULL )
                {
                    const int nReadX = (nXSize > 256) ? 256 : nXSize;
                    const int nReadY = (nYSize > 256) ? 256 : nYSize;
                    GDALDataType eDT = poBand->GetRasterDataType();
                    int nBytes = GDALGetDataTypeSizeBytes(eDT);
                    if( nBytes <= 0 ) nBytes = 1;
                    const size_t nBufSize =
                        static_cast<size_t>(nReadX) * nReadY * nBytes;
                    if( nReadX > 0 && nReadY > 0 && nBufSize < 16u * 1024 * 1024 )
                    {
                        void* pBuf = VSIMalloc(nBufSize);
                        if( pBuf != NULL )
                        {
                            poBand->RasterIO(
                                GF_Read, 0, 0, nReadX, nReadY,
                                pBuf, nReadX, nReadY, eDT,
                                0, 0, NULL );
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