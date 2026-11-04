/******************************************************************************
 * Sibling-bug harness for the LERC2 ReadTile heap-buffer-overflow.
 *
 * Root cause: Lerc2::ReadTile / ReadTiles / Decode trust header-derived
 * geometry (nCols/nRows/microBlockSize/numValidPixel) and the bit-stuffed /
 * uncompressed tile payload without validating that the source blob actually
 * contains enough bytes. When a tile claims uncompressed/const/bit-stuffed
 * data that runs past the end of the decompression source buffer, ReadTile
 * dereferences past the heap allocation made in GDALMRFRasterBand::IReadBlock.
 *
 * The only public route into that code is the MRF driver: open an MRF
 * dataset whose data tile is a LERC2 blob, then force a decode by reading /
 * checksumming the raster band. We keep the reference harness's bytes->API
 * mapping (raw (data,size) handed to GDALOpen via /vsimem) so the recorded
 * PoC remains a valid seed, then EXPLORE by driving the parsed band through
 * several additional RasterIO-backed entry points that all funnel into
 * GetLockedBlockRef -> IReadBlock -> LERC_Band::Decompress -> Lerc2::Decode.
 ******************************************************************************/

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include <unistd.h>

#include <algorithm>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_vsi.h"
#include "gdal_alg.h"
#include "gdal_frmts.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>

#ifndef GDAL_SKIP
#define GDAL_SKIP "CAD"
#endif

#ifndef MEM_FILENAME
#define MEM_FILENAME "/vsimem/test"
#endif

extern "C" int LLVMFuzzerInitialize(int* argc, char*** argv);
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerInitialize(int* /*argc*/, char*** argv)
{
    const char* exe_path = (*argv)[0];
    CPLSetConfigOption("GDAL_DATA", CPLGetPath(exe_path));
    CPLSetConfigOption("GDAL_SKIP", GDAL_SKIP);
    // Keep the LERC/MRF decode paths cheap and in-process.
    CPLSetConfigOption("CPL_TMPDIR", "/tmp");
    GDALAllRegister();
    return 0;
}

// Exercise every public band operation that ends up calling
// GetLockedBlockRef -> IReadBlock -> LERC_Band::Decompress -> Lerc2::Decode,
// which is where the ReadTile overflow lives. Each of these is a distinct
// "sibling" call path into the same under-validated decode region.
static void ExerciseBand(GDALRasterBandH hBand, int nXSize, int nYSize)
{
    if( hBand == nullptr )
        return;

    const int nUseX = std::min(1024, nXSize);
    const int nUseY = std::min(1024, nYSize);
    if( nUseX < 1 || nUseY < 1 )
        return;

    // Path 1: GDALChecksumImage -> GDALRasterIO -> IRasterIO -> GetLockedBlockRef
    // (the original crash path).
    GDALChecksumImage(hBand, 0, 0, nUseX, nUseY);

    // Path 2: Direct RasterIO read into a caller buffer. Same decode path,
    // but a different geometry/spacing combination through IRasterIO.
    {
        const int w = std::min(32, nUseX);
        const int h = std::min(32, nUseY);
        if( w >= 1 && h >= 1 )
        {
            size_t cnt = static_cast<size_t>(w) * static_cast<size_t>(h);
            // Read as Float64 to also stress the type-conversion copy path.
            double* buf = static_cast<double*>(
                VSIMalloc(cnt * sizeof(double)));
            if( buf )
            {
                memset(buf, 0, cnt * sizeof(double));
                GDALRasterIO(hBand, GF_Read, 0, 0, w, h,
                             buf, w, h, GDT_Float64, 0, 0);
                VSIFree(buf);
            }
        }
    }

    // Path 3: ComputeRasterMinMax -> GetLockedBlockRef, another consumer of
    // the decoded block data.
    {
        double adfMinMax[2] = {0.0, 0.0};
        GDALComputeRasterMinMax(hBand, TRUE, adfMinMax);
    }

    // Path 4: Statistics -> block reads over the full raster.
    {
        double dfMin = 0, dfMax = 0, dfMean = 0, dfStd = 0;
        GDALComputeRasterStatistics(hBand, TRUE,
                                    &dfMin, &dfMax, &dfMean, &dfStd,
                                    nullptr, nullptr);
    }

    // Path 5: Histogram -> block reads, yet another route into IReadBlock.
    {
        GUIntBig anHist[16];
        memset(anHist, 0, sizeof(anHist));
        GDALGetRasterHistogramEx(hBand, 0.0, 255.0, 16, anHist,
                                 FALSE, TRUE, nullptr, nullptr);
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if( size == 0 )
        return 0;

    // ---- Anchor: exact bytes->API mapping of the reference harness. ----
    // The whole input is the dataset blob, written to a /vsimem file and
    // opened by GDAL. The recorded LERC2/MRF PoC is a valid seed this way.
    VSILFILE* fp = VSIFileFromMemBuffer(
        MEM_FILENAME,
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        static_cast<vsi_l_offset>(size),
        FALSE );
    if( fp != nullptr )
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hDS = GDALOpenEx(
        MEM_FILENAME,
        GDAL_OF_RASTER | GDAL_OF_READONLY,
        nullptr, nullptr, nullptr);

    if( hDS != nullptr )
    {
        const int nXSize = GDALGetRasterXSize(hDS);
        const int nYSize = GDALGetRasterYSize(hDS);
        const int nBands = std::min(10, GDALGetRasterCount(hDS));

        // Guard against pathological block sizes (as the reference harness
        // does) so we don't spend forever on a single giant allocation.
        bool bDoWork = true;
        if( nBands > 0 )
        {
            int nBlockXSize = 0, nBlockYSize = 0;
            GDALGetBlockSize(GDALGetRasterBand(hDS, 1),
                             &nBlockXSize, &nBlockYSize);
            if( nBlockYSize > 0 &&
                nBlockXSize > 10 * 1024 * 1024 / nBlockYSize )
                bDoWork = false;
        }

        if( bDoWork )
        {
            for( int i = 0; i < nBands; i++ )
            {
                GDALRasterBandH hBand = GDALGetRasterBand(hDS, i + 1);
                ExerciseBand(hBand, nXSize, nYSize);

                // Also drive the overview / mask bands if present: these are
                // additional GDALRasterBand instances whose IReadBlock also
                // routes through the MRF/LERC decode region.
                if( hBand != nullptr )
                {
                    int nOv = GDALGetOverviewCount(hBand);
                    for( int o = 0; o < std::min(4, nOv); o++ )
                    {
                        GDALRasterBandH hOv = GDALGetOverview(hBand, o);
                        if( hOv )
                            ExerciseBand(hOv,
                                         GDALGetRasterBandXSize(hOv),
                                         GDALGetRasterBandYSize(hOv));
                    }

                    GDALRasterBandH hMask = GDALGetMaskBand(hBand);
                    if( hMask && hMask != hBand )
                        ExerciseBand(hMask,
                                     GDALGetRasterBandXSize(hMask),
                                     GDALGetRasterBandYSize(hMask));
                }
            }
        }

        GDALClose(hDS);
    }

    CPLPopErrorHandler();

    VSIUnlink(MEM_FILENAME);
    return 0;
}