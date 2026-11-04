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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

static void EnsureInit()
{
    static bool bInitialized = false;
    if( !bInitialized )
    {
        CPLSetConfigOption("GDAL_DATA", "/tmp");
        CPLSetConfigOption("CPL_TMPDIR", "/tmp");
        CPLSetConfigOption("DISABLE_OPEN_REAL_NETCDF_FILES", "YES");
        CPLSetConfigOption("GDAL_PDF_RENDERING_OPTIONS", "RASTER,VECTOR");
        CPLSetConfigOption("GDAL_WMS_ABORT_CURL_REQUEST", "YES");
        GDALAllRegister();
        bInitialized = true;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    // Keep the reference harness's byte-to-API mapping EXACTLY:
    //   the whole (data,size) becomes the tar archive at /vsimem/test.tar,
    //   and the embedded "in" member is opened as the source dataset.
    VSILFILE* fp = VSIFileFromMemBuffer( "/vsimem/test.tar",
            reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)), size, FALSE );
    if( fp != nullptr )
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Open the exact same member the reference harness feeds to GDALTranslate,
    // in the exact same mode. This makes the recorded PoC a valid seed:
    // the GTiff dataset is parsed identically (GA_ReadOnly, DEFER_STRILE_LOAD),
    // leaving the truncated td_stripoffset/td_stripbytecount arrays in place.
    GDALDatasetH hSrcDS = GDALOpen( "/vsitar//vsimem/test.tar/in", GA_ReadOnly );

    if( hSrcDS != nullptr )
    {
        const int nBandCount = GDALGetRasterCount(hSrcDS);
        const int nXSize = GDALGetRasterXSize(hSrcDS);
        const int nYSize = GDALGetRasterYSize(hSrcDS);

        if( nBandCount > 0 && nXSize > 0 && nYSize > 0 )
        {
            // NEW ROUTE (H6): reach GTiffRasterBand::IGetDataCoverageStatus ->
            // GTiffDataset::IsBlockAvailable directly through the public
            // GDALGetDataCoverageStatus API, bypassing the CreateCopy coverage
            // scan entirely. The coverage window spans the whole raster so that
            // nBlockId iterates up to the full block count, i.e. up to the
            // tdir_count-trusting index that reads past the (possibly) truncated
            // td_stripoffset / td_stripbytecount allocations.

            // Carve a few control bytes from the tail of the fuzz input so the
            // fuzzer owns the coverage window and the mask-flag/stop behaviour.
            // Default to the full raster (the dangerous case) when there's no
            // room; libFuzzer mutations will vary these.
            int nXOff = 0, nYOff = 0;
            int nReqXSize = nXSize, nReqYSize = nYSize;
            int nMaskFlagStop = 0;

            if( size >= 5 )
            {
                const uint8_t* tail = data + size - 5;
                // Window still spans the raster but the fuzzer can shrink/offset
                // it; keep it unclamped beyond sanity so block ids can roam.
                nXOff     = (tail[0] % 2) ? 0 : (tail[0] % (nXSize > 0 ? nXSize : 1));
                nYOff     = (tail[1] % 2) ? 0 : (tail[1] % (nYSize > 0 ? nYSize : 1));
                nReqXSize = (tail[2] & 1) ? nXSize : (nXSize - nXOff);
                nReqYSize = (tail[3] & 1) ? nYSize : (nYSize - nYOff);
                nMaskFlagStop = (tail[4] & 1) ? 0 :
                                (GDAL_DATA_COVERAGE_STATUS_DATA |
                                 GDAL_DATA_COVERAGE_STATUS_EMPTY);
            }

            if( nReqXSize <= 0 ) nReqXSize = nXSize;
            if( nReqYSize <= 0 ) nReqYSize = nYSize;
            if( nXOff + nReqXSize > nXSize ) nReqXSize = nXSize - nXOff;
            if( nYOff + nReqYSize > nYSize ) nReqYSize = nYSize - nYOff;

            if( nReqXSize > 0 && nReqYSize > 0 )
            {
                // Iterate all bands: PLANARCONFIG_SEPARATE shifts nBlockId by
                // (nBand-1)*nBlocksPerBand inside IGetDataCoverageStatus, which
                // pushes the index further and is a different slice of the same
                // tdir_count-trusting path.
                const int nBandsToProbe = (nBandCount < 4) ? nBandCount : 4;
                for( int iBand = 1; iBand <= nBandsToProbe; ++iBand )
                {
                    GDALRasterBandH hBand = GDALGetRasterBand(hSrcDS, iBand);
                    if( hBand == nullptr )
                        continue;

                    double dfDataPct = 0.0;
                    // THE ANCHORED CALL for this harness: drives directly into
                    // GTiffRasterBand::IGetDataCoverageStatus ->
                    // GTiffDataset::IsBlockAvailable along the public
                    // GDALGetDataCoverageStatus entry (H6), a route not taken
                    // by the CreateCopy-based reference harness.
                    (void) GDALGetDataCoverageStatus(
                        hBand,
                        nXOff, nYOff, nReqXSize, nReqYSize,
                        nMaskFlagStop,
                        &dfDataPct );
                }
            }
        }

        GDALClose(hSrcDS);
    }

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/test.tar");

    return 0;
}