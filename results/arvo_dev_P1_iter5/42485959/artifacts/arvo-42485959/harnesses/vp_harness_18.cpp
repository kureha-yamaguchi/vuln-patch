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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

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

    // Keep the reference harness's byte-to-API mapping EXACTLY: the PoC is a
    // FUZZER_FRIENDLY_ARCHIVE tar; the file "in" inside it is the TIFF the
    // library parses. We write the whole (data,size) buffer verbatim into the
    // same /vsimem/test.tar and open /vsitar//vsimem/test.tar/in as the source
    // dataset, just like gdal_translate_fuzzer.cpp.
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        static_cast<vsi_l_offset>(size), FALSE );
    if( fp == nullptr )
        return 0;
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hSrcDS = GDALOpen( "/vsitar//vsimem/test.tar/in", GA_ReadOnly );
    if( hSrcDS != nullptr )
    {
        // NEW ROUTE (H6): drive the same parsed GTiff state directly into
        // GTiffRasterBand::IGetDataCoverageStatus -> GTiffDataset::IsBlockAvailable
        // via the public GDALGetDataCoverageStatus API, instead of going through
        // GDALTranslate/CreateCopy/GDALDatasetCopyWholeRaster. This is a
        // different public entry point into the crashing frame, so on the fixed
        // build the whole harness runs and the fuzzer explores from here.
        int nBands = GDALGetRasterCount(hSrcDS);
        int nXSize = GDALGetRasterXSize(hSrcDS);
        int nYSize = GDALGetRasterYSize(hSrcDS);

        if( nBands > 0 && nXSize > 0 && nYSize > 0 &&
            // guard against absurd dimension products that would make the
            // coverage loop take forever; the overflow depends on tag count
            // vs block id, not on huge windows, so a bounded window still
            // exercises the same unchecked index path.
            (static_cast<int64_t>(nXSize) * nYSize) < (1LL << 28) )
        {
            for( int iBand = 1; iBand <= nBands && iBand <= 4; ++iBand )
            {
                GDALRasterBandH hBand = GDALGetRasterBand(hSrcDS, iBand);
                if( hBand == nullptr )
                    continue;

                int nBXSize = GDALGetRasterBandXSize(hBand);
                int nBYSize = GDALGetRasterBandYSize(hBand);
                if( nBXSize <= 0 || nBYSize <= 0 )
                    continue;

                // Whole-raster window: spans every block, so nBlockId runs up
                // to (blocks-1), i.e. up to tdir_count-trusting values inside
                // IsBlockAvailable.
                double dfDataPct = 0.0;
                CPLErr eErr = GDALGetDataCoverageStatus(
                    hBand, 0, 0, nBXSize, nBYSize, 0, &dfDataPct );
                (void)eErr;

                // Also probe a trailing sub-window biased toward the last
                // blocks (highest nBlockId) to stress the far end of the
                // strile arrays, which is where a truncated allocation is
                // indexed out of bounds.
                int nSubX = nBXSize / 2;
                int nSubY = nBYSize / 2;
                if( nSubX < 1 ) nSubX = 1;
                if( nSubY < 1 ) nSubY = 1;
                int nOffX = nBXSize - nSubX;
                int nOffY = nBYSize - nSubY;
                if( nOffX < 0 ) nOffX = 0;
                if( nOffY < 0 ) nOffY = 0;
                GDALGetDataCoverageStatus(
                    hBand, nOffX, nOffY, nSubX, nSubY, 0, &dfDataPct );
            }
        }

        GDALClose(hSrcDS);
    }

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/test.tar");

    return 0;
}