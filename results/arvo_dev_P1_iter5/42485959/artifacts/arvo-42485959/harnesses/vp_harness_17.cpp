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

extern "C" int LLVMFuzzerInitialize(int* argc, char*** argv);
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerInitialize(int* /*argc*/, char*** argv)
{
    const char* exe_path = (*argv)[0];
    CPLSetConfigOption("GDAL_DATA", CPLGetPath(exe_path));
    CPLSetConfigOption("CPL_TMPDIR", "/tmp");
    CPLSetConfigOption("DISABLE_OPEN_REAL_NETCDF_FILES", "YES");
    CPLSetConfigOption("GDAL_PDF_RENDERING_OPTIONS", "RASTER,VECTOR");
    CPLSetConfigOption("GDAL_WMS_ABORT_CURL_REQUEST", "YES");
    GDALAllRegister();
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // Feed the PoC bytes to the API exactly as the reference harness does:
    // the whole (data,size) buffer IS the FUZZER_FRIENDLY_ARCHIVE tar, and
    // GDALOpen is pointed at the "in" member inside it.
    VSILFILE* fp = VSIFileFromMemBuffer( "/vsimem/test.tar",
            reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)), size, FALSE );
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hSrcDS = GDALOpen( "/vsitar//vsimem/test.tar/in", GA_ReadOnly );
    if( hSrcDS != NULL )
    {
        const int nBandCount = GDALGetRasterCount(hSrcDS);
        const int nXSize = GDALGetRasterXSize(hSrcDS);
        const int nYSize = GDALGetRasterYSize(hSrcDS);

        if( nBandCount >= 1 && nXSize > 0 && nYSize > 0 &&
            // Keep the raster small enough that the per-input work is bounded,
            // but large enough to span multiple blocks.
            (static_cast<int64_t>(nXSize) * nYSize) < (1 << 26) )
        {
            // ROUTE H6: drive GDALGetDataCoverageStatus directly into
            // GTiffRasterBand::IGetDataCoverageStatus -> IsBlockAvailable,
            // on band 1, over a window spanning the whole raster. This is the
            // crashing frame reached through a different public entry point
            // than CreateCopy (which is what the reference/anchor harness used).
            GDALRasterBandH hBand = GDALGetRasterBand(hSrcDS, 1);
            if( hBand != NULL )
            {
                double dfDataPct = 0.0;

                // 1) full-raster window: exercises every block id up to the
                //    last block, so IGetDataCoverageStatus indexes the (possibly
                //    truncated) td_stripoffset/td_stripbytecount arrays up to
                //    tdir_count via IsBlockAvailable.
                GDALGetDataCoverageStatus(hBand, 0, 0, nXSize, nYSize,
                                          0, &dfDataPct);

                // 2) tail window: carve an offset from the fuzz bytes so the
                //    first block id examined is near the far end of the raster,
                //    hitting high block ids directly. Give libFuzzer the full
                //    range of the window parameters (no safe clamping of the
                //    block-id arithmetic beyond raster bounds).
                if( size >= 4 )
                {
                    uint32_t v = static_cast<uint32_t>(data[0])
                               | (static_cast<uint32_t>(data[1]) << 8)
                               | (static_cast<uint32_t>(data[2]) << 16)
                               | (static_cast<uint32_t>(data[3]) << 24);
                    int nXOff = static_cast<int>(v % static_cast<uint32_t>(nXSize));
                    int nWinX = nXSize - nXOff;
                    if( nWinX < 1 ) nWinX = 1;

                    int nYOff = 0;
                    int nWinY = nYSize;
                    if( size >= 8 )
                    {
                        uint32_t vy = static_cast<uint32_t>(data[4])
                                    | (static_cast<uint32_t>(data[5]) << 8)
                                    | (static_cast<uint32_t>(data[6]) << 16)
                                    | (static_cast<uint32_t>(data[7]) << 24);
                        nYOff = static_cast<int>(vy % static_cast<uint32_t>(nYSize));
                        nWinY = nYSize - nYOff;
                        if( nWinY < 1 ) nWinY = 1;
                    }

                    GDALGetDataCoverageStatus(hBand, nXOff, nYOff,
                                              nWinX, nWinY, 0, &dfDataPct);

                    // 3) single-cell window at the last pixel: forces the
                    //    maximum block id directly, the most likely to exceed a
                    //    truncated strile array.
                    GDALGetDataCoverageStatus(hBand,
                                              nXSize - 1, nYSize - 1, 1, 1,
                                              0, &dfDataPct);
                }

                // 4) also exercise the other bands' coverage status so separate
                //    planar configs (nBlockId offset by band) are hit too.
                for( int iBand = 2; iBand <= nBandCount && iBand <= 4; ++iBand )
                {
                    GDALRasterBandH hB = GDALGetRasterBand(hSrcDS, iBand);
                    if( hB != NULL )
                    {
                        double dfPct = 0.0;
                        GDALGetDataCoverageStatus(hB, 0, 0, nXSize, nYSize,
                                                  0, &dfPct);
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