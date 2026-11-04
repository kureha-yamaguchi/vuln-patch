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
        // Keep strile deferred loading behaviour that the crash depends on.
        GDALAllRegister();
        bInit = true;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    // --- Keep the reference harness's byte->API mapping EXACTLY. ---
    // The PoC is a FUZZER_FRIENDLY_ARCHIVE tar: the raw (data,size) buffer is
    // mounted as /vsimem/test.tar, and the member "in" is the GeoTIFF whose
    // strile tag counts are oversized relative to the libtiff-truncated arrays.
    VSILFILE* fp = VSIFileFromMemBuffer( "/vsimem/test.tar",
            reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)), size, FALSE );
    if( fp != NULL )
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Open the source dataset the same way the reference harness does.
    GDALDatasetH hSrcDS = GDALOpen( "/vsitar//vsimem/test.tar/in", GA_ReadOnly );

    if( hSrcDS != NULL )
    {
        const int nBands = GDALGetRasterCount(hSrcDS);
        const int nXSize = GDALGetRasterXSize(hSrcDS);
        const int nYSize = GDALGetRasterYSize(hSrcDS);

        // ----------------------------------------------------------------
        // NEW ROUTE (H3): drive a DIRECT raster read into IsBlockAvailable.
        //
        // For an uncompressed striped GeoTIFF whose BitsPerSample is a
        // non-power-of-2 value (e.g. 12 bits => NBITS), GDAL instantiates
        // GTiffOddBitsBand, and GTiffOddBitsBand::IReadBlock calls
        // poGDS->IsBlockAvailable(nBlockId, ...). A plain RasterIO read
        // reaches that site WITHOUT going through CreateCopy /
        // GDALDatasetCopyWholeRaster / IGetDataCoverageStatus, which is the
        // only route the already-accepted harnesses use.
        //
        // We read every block of band 1 so that nBlockId sweeps the full
        // 0..nBlocksPerBand-1 range, maximising the chance of indexing the
        // truncated td_stripoffset/td_stripbytecount arrays past their
        // allocation when tdir_count > allocated element count.
        // ----------------------------------------------------------------
        if( nBands >= 1 && nXSize > 0 && nYSize > 0 )
        {
            GDALRasterBandH hBand = GDALGetRasterBand(hSrcDS, 1);
            if( hBand != NULL )
            {
                int nBlockXSize = 0, nBlockYSize = 0;
                GDALGetBlockSize(hBand, &nBlockXSize, &nBlockYSize);

                if( nBlockXSize > 0 && nBlockYSize > 0 )
                {
                    const GDALDataType eDT = GDALGetRasterDataType(hBand);
                    int nDTBytes = GDALGetDataTypeSizeBytes(eDT);
                    if( nDTBytes <= 0 )
                        nDTBytes = 1;

                    // Bound the per-input work so the fuzzer stays fast.
                    const int nBlocksX = (nXSize + nBlockXSize - 1) / nBlockXSize;
                    const int nBlocksY = (nYSize + nBlockYSize - 1) / nBlockYSize;

                    // Cap total blocks examined to keep execs/sec high.
                    const long nMaxBlocks = 4096;
                    long nSeen = 0;

                    // ReadBlock-sized buffer (one block worth of pixels).
                    const size_t nBufElems =
                        static_cast<size_t>(nBlockXSize) *
                        static_cast<size_t>(nBlockYSize);
                    void* pBlockBuf = VSIMalloc(nBufElems * nDTBytes);

                    if( pBlockBuf != NULL )
                    {
                        for( int iy = 0; iy < nBlocksY && nSeen < nMaxBlocks; ++iy )
                        {
                            for( int ix = 0; ix < nBlocksX && nSeen < nMaxBlocks; ++ix )
                            {
                                // GDALReadBlock funnels straight into
                                // GTiff(OddBits)Band::IReadBlock, which calls
                                // IsBlockAvailable for the strile lookup.
                                GDALReadBlock(hBand, ix, iy, pBlockBuf);
                                ++nSeen;
                            }
                        }
                        VSIFree(pBlockBuf);
                    }

                    // Also exercise a windowed RasterIO read (different entry
                    // into the same block machinery) covering the first rows.
                    const int nReadX = (nXSize < 256) ? nXSize : 256;
                    const int nReadY = (nYSize < 256) ? nYSize : 256;
                    if( nReadX > 0 && nReadY > 0 )
                    {
                        const size_t nIOElems =
                            static_cast<size_t>(nReadX) *
                            static_cast<size_t>(nReadY);
                        void* pIOBuf = VSIMalloc(nIOElems * nDTBytes);
                        if( pIOBuf != NULL )
                        {
                            GDALRasterIO(hBand, GF_Read,
                                         0, 0, nReadX, nReadY,
                                         pIOBuf, nReadX, nReadY,
                                         eDT, 0, 0);
                            VSIFree(pIOBuf);
                        }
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