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

// H6 route: GDALOpen the crafted TIFF and drive RasterIO over the full image so
// GTiffDataset::LoadBlockBuf is invoked for each block id on the read path.
// This is a distinct route from the CreateCopy/CopyWholeRaster anchor: we call
// GDALDatasetRasterIO / GDALRasterIO (band read) directly, which flows through
// GTiffRasterBand::IReadBlock -> IsBlockAvailable -> LoadBlockBuf, exercising
// the same undersized-strip-array assumption via LoadBlockBuf's block loading.

static void EnsureInit()
{
    static bool bInit = false;
    if( !bInit )
    {
        CPLSetConfigOption("CPL_TMPDIR", "/tmp");
        CPLSetConfigOption("GDAL_WMS_ABORT_CURL_REQUEST", "YES");
        GDALAllRegister();
        bInit = true;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    // Keep the reference harness's bytes-to-API mapping: the whole (data,size)
    // buffer is a FUZZER_FRIENDLY_ARCHIVE containing an "in" member that is the
    // crafted TIFF. Splice it into /vsimem untouched.
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/h6.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        size, FALSE );
    if( fp == NULL )
        return 0;
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Open the crafted TIFF read-only so the DEFER_STRILE_LOAD /
    // eAccess==GA_ReadOnly deferred-strile path in IsBlockAvailable is active.
    GDALDatasetH hDS = GDALOpen( "/vsitar//vsimem/h6.tar/in", GA_ReadOnly );
    if( hDS != NULL )
    {
        const int nXSize = GDALGetRasterXSize(hDS);
        const int nYSize = GDALGetRasterYSize(hDS);
        const int nBands = GDALGetRasterCount(hDS);

        // Guard against absurd allocations: the fuzz input controls image
        // dimensions, but RasterIO over an enormous raster would just OOM.
        // Clamp only the allocation size we create for the output buffer, NOT
        // the block-id math that IsBlockAvailable performs internally.
        if( nXSize > 0 && nYSize > 0 && nBands > 0 &&
            (double)nXSize * nYSize <= 4.0 * 1024 * 1024 )
        {
            // Drive the full image through band RasterIO. This iterates every
            // block of every band, invoking IReadBlock -> IsBlockAvailable ->
            // LoadBlockBuf for each block id, including ids beyond the strip
            // array allocation if td_nstrips disagrees with the tag counts.
            for( int iBand = 1; iBand <= nBands; ++iBand )
            {
                GDALRasterBandH hBand = GDALGetRasterBand(hDS, iBand);
                if( hBand == NULL )
                    continue;

                int nBlockXSize = 0, nBlockYSize = 0;
                GDALGetBlockSize(hBand, &nBlockXSize, &nBlockYSize);
                if( nBlockXSize <= 0 || nBlockYSize <= 0 )
                    continue;

                const GDALDataType eDT = GDALGetRasterDataType(hBand);
                const int nDTSize = GDALGetDataTypeSizeBytes(eDT);
                if( nDTSize <= 0 )
                    continue;

                // Read a single representative line-span at a time to keep the
                // output buffer small while still touching every block row.
                const size_t nLineBytes =
                    static_cast<size_t>(nXSize) * nDTSize;
                void* pBuf = VSIMalloc(nLineBytes);
                if( pBuf == NULL )
                    continue;

                // Walk block rows so each strip/tile block id is requested via
                // LoadBlockBuf, which trusts the (possibly undersized) strip
                // offset/bytecount arrays.
                for( int iY = 0; iY < nYSize; iY += nBlockYSize )
                {
                    const int nReqY =
                        (iY + 1 <= nYSize) ? 1 : (nYSize - iY);
                    CPLErr eErr = GDALRasterIO(
                        hBand, GF_Read,
                        0, iY, nXSize, (nReqY > 0 ? nReqY : 1),
                        pBuf, nXSize, 1, eDT, 0, 0 );
                    if( eErr == CE_Failure )
                        break;
                }

                VSIFree(pBuf);
            }
        }

        GDALClose(hDS);
    }

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/h6.tar");
    return 0;
}