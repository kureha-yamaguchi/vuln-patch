/******************************************************************************
 * GDAL fuzz harness — sibling hypothesis H1: GTiffRasterBand::IReadBlock.
 *
 * Root cause: GTiffDataset::IsBlockAvailable trusts that td_nstrips /
 * nStripArrayAlloc stay consistent with the actual allocated strip arrays
 * for a deferred-strile (INTERNAL_LIBTIFF + DEFER_STRILE_LOAD) TIFF, so a
 * crafted TIFF where those disagree lets it read past the heap allocation.
 *
 * The PoC reaches IsBlockAvailable through CreateCopy -> CopyWholeRaster ->
 * IGetDataCoverageStatus. This harness drives the SAME crafted TIFF through a
 * different caller of IsBlockAvailable: GTiffRasterBand::IReadBlock, reached
 * via GDALDatasetRasterIO / ReadBlock, instead of CreateCopy.
 *
 * Byte-to-API mapping is kept identical to the reference gdal_translate
 * fuzzer: the whole (data,size) buffer is the FUZZER_FRIENDLY_ARCHIVE tar,
 * opened via /vsitar//vsimem/test.tar/in. We just read from it rather than
 * CreateCopy it.
 ****************************************************************************/

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_string.h"
#include "cpl_vsi.h"
#include "gdal_priv.h"
#include "gdal_utils.h"
#include "gdal_frmts.h"

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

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

    // Same byte-to-API mapping as the reference harness: the whole buffer is
    // the FUZZER_FRIENDLY_ARCHIVE tar placed in /vsimem.
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        size, FALSE );
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hSrcDS = GDALOpen( "/vsitar//vsimem/test.tar/in", GA_ReadOnly );
    if( hSrcDS != NULL )
    {
        GDALDataset* poDS = reinterpret_cast<GDALDataset*>(hSrcDS);

        const int nBands = poDS->GetRasterCount();
        const int nXSize = poDS->GetRasterXSize();
        const int nYSize = poDS->GetRasterYSize();

        // Keep per-input work small; only pursue plausibly-sized rasters.
        if( nBands > 0 && nXSize > 0 && nYSize > 0 &&
            static_cast<GIntBig>(nXSize) * nYSize < 100 * 1000 * 1000 )
        {
            for( int iBand = 1; iBand <= nBands; ++iBand )
            {
                GDALRasterBand* poBand = poDS->GetRasterBand(iBand);
                if( poBand == NULL )
                    continue;

                int nBXSize = 0, nBYSize = 0;
                poBand->GetBlockSize(&nBXSize, &nBYSize);
                if( nBXSize <= 0 || nBYSize <= 0 )
                    continue;

                const int nBlocksPerRow =
                    (nXSize + nBXSize - 1) / nBXSize;
                const int nBlocksPerCol =
                    (nYSize + nBYSize - 1) / nBYSize;

                // Walk every block id so IsBlockAvailable is indexed across
                // the full nBlockId range derived from raster/block geometry
                // -- this is where the undersized strip-array assumption is
                // violated along the IReadBlock route.
                for( int iY = 0; iY < nBlocksPerCol; ++iY )
                {
                    for( int iX = 0; iX < nBlocksPerRow; ++iX )
                    {
                        GDALRasterBlock* poBlock =
                            poBand->GetLockedBlockRef(iX, iY, FALSE);
                        if( poBlock != NULL )
                        {
                            poBlock->DropLock();
                        }
                    }
                }

                // Also drive the data-coverage-status path (the PoC's own
                // caller of IsBlockAvailable) over the whole image via the
                // public GDALRasterBand API, a distinct route from CreateCopy.
                poBand->GetDataCoverageStatus(0, 0, nXSize, nYSize);
            }

            // Finally, a whole-image RasterIO read: routes the same bytes
            // through GTiffRasterBand::IReadBlock for real decode work.
            const int nReadX = nXSize < 256 ? nXSize : 256;
            const int nReadY = nYSize < 256 ? nYSize : 256;
            if( nReadX > 0 && nReadY > 0 )
            {
                size_t nBufSize =
                    static_cast<size_t>(nReadX) * nReadY * nBands;
                void* pBuf = VSIMalloc(nBufSize);
                if( pBuf != NULL )
                {
                    GDALDatasetRasterIO(
                        hSrcDS, GF_Read,
                        0, 0, nReadX, nReadY,
                        pBuf, nReadX, nReadY,
                        GDT_Byte,
                        nBands, NULL,
                        0, 0, 0 );
                    VSIFree(pBuf);
                }
            }
        }

        GDALClose(hSrcDS);
    }

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/test.tar");

    return 0;
}