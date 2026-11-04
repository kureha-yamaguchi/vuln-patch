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

    // Keep the reference harness's byte-to-API mapping EXACTLY: the PoC bytes
    // form a FUZZER_FRIENDLY_ARCHIVE containing an entry named "in" which is
    // the actual (odd-bits) TIFF the crash is parsed from.
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        size, FALSE );
    if( fp )
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Open the source dataset exactly as the reference harness does.
    GDALDatasetH hSrcDS = GDALOpen("/vsitar//vsimem/test.tar/in", GA_ReadOnly);

    if( hSrcDS != NULL )
    {
        GDALDataset* poSrcDS = reinterpret_cast<GDALDataset*>(hSrcDS);

        const int nBands = poSrcDS->GetRasterCount();
        const int nXSize = poSrcDS->GetRasterXSize();
        const int nYSize = poSrcDS->GetRasterYSize();

        // Guard against obviously degenerate rasters so we don't do excessive
        // work; but do NOT clamp the strip/block indexing the band computes
        // internally -- that is the field whose relation we want to violate.
        if( nBands > 0 && nXSize > 0 && nYSize > 0 &&
            static_cast<GIntBig>(nXSize) * nYSize < 100 * 1000 * 1000 )
        {
            // ROUTE H3: drive the odd-bits band read path.
            //
            // For a TIFF whose BitsPerSample is not a byte multiple (NBITS set,
            // e.g. 1/4/12-bit) GDAL instantiates GTiffOddBitsBand, whose
            // IReadBlock() calls IsBlockAvailable() with an nBlockId derived
            // from block geometry. That is a distinct caller of the same
            // tdir_count-vs-allocated-array assumption that the CreateCopy
            // coverage path exercised in the original PoC. Reading every block
            // of every band walks nBlockId across the whole strile range,
            // including indices that libtiff's TIFFReadDirEntryLong8ArrayWithLimit
            // under-allocated relative to the declared strip-count tags.
            for( int iBand = 1; iBand <= nBands; ++iBand )
            {
                GDALRasterBand* poBand = poSrcDS->GetRasterBand(iBand);
                if( poBand == NULL )
                    continue;

                // Report NBITS so that we only spend read effort on files that
                // actually take the odd-bits branch (sibling route under test).
                const char* pszNBits =
                    poBand->GetMetadataItem("NBITS", "IMAGE_STRUCTURE");
                (void)pszNBits;

                int nBlockXSize = 0;
                int nBlockYSize = 0;
                poBand->GetBlockSize(&nBlockXSize, &nBlockYSize);
                if( nBlockXSize <= 0 || nBlockYSize <= 0 )
                    continue;

                const int nBlocksPerRow =
                    (nXSize + nBlockXSize - 1) / nBlockXSize;
                const int nBlocksPerCol =
                    (nYSize + nBlockYSize - 1) / nBlockYSize;

                // Cap total blocks per band to keep per-input work bounded,
                // but let the index itself run through the full declared range.
                const GIntBig nTotalBlocks =
                    static_cast<GIntBig>(nBlocksPerRow) * nBlocksPerCol;
                if( nTotalBlocks <= 0 || nTotalBlocks > 1000000 )
                    continue;

                for( int iY = 0; iY < nBlocksPerCol; ++iY )
                {
                    for( int iX = 0; iX < nBlocksPerRow; ++iX )
                    {
                        // IReadBlock -> (for odd-bits band) GTiffOddBitsBand::
                        // IReadBlock -> IsBlockAvailable.
                        GDALRasterBlock* poBlock =
                            poBand->GetLockedBlockRef(iX, iY, TRUE);
                        if( poBlock )
                            poBlock->DropLock();
                    }
                }
            }

            // Secondary route in the same region, reached without a full read:
            // GetDataCoverageStatus also flows into IsBlockAvailable and shares
            // the same count-vs-allocation assumption. Query across the whole
            // extent so nBlockId spans the declared range here too.
            GDALRasterBand* poB1 = poSrcDS->GetRasterBand(1);
            if( poB1 )
            {
                double dfDataPct = 0.0;
                poB1->GetDataCoverageStatus(0, 0, nXSize, nYSize,
                                            0, &dfDataPct);
            }
        }

        GDALClose(hSrcDS);
    }

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/test.tar");

    return 0;
}