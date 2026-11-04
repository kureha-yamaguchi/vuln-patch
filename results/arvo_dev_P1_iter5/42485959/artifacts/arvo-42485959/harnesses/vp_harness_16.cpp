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
    // Keep the reference harness's byte-to-API mapping EXACTLY:
    // the whole (data,size) buffer is a FUZZER_FRIENDLY_ARCHIVE tar that
    // contains a member "in" which is the TIFF the PoC was shaped around.
    static int bInit = 0;
    if( !bInit )
    {
        bInit = 1;
        // LLVMFuzzerInitialize may not have been invoked by all drivers;
        // GDALAllRegister is idempotent.
        if( GDALGetDriverCount() == 0 )
            GDALAllRegister();
    }

    VSILFILE* fp = VSIFileFromMemBuffer( "/vsimem/test.tar",
            reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)), size, FALSE );
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Open the embedded TIFF exactly like the reference harness does, GA_ReadOnly,
    // so that eAccess==GA_ReadOnly and DEFER_STRILE_LOAD path in IsBlockAvailable
    // is taken. This keeps the PoC bytes flowing into the same parse that sizes
    // the truncated td_stripoffset / td_stripbytecount arrays.
    GDALDatasetH hSrcDS = GDALOpen( "/vsitar//vsimem/test.tar/in", GA_ReadOnly );
    if( hSrcDS != NULL )
    {
        const int nBands = GDALGetRasterCount(hSrcDS);
        const int nXSize = GDALGetRasterXSize(hSrcDS);
        const int nYSize = GDALGetRasterYSize(hSrcDS);

        // EXPLORE (H6): drive the parsed state directly into
        // GTiffRasterBand::IGetDataCoverageStatus via the public
        // GDALGetDataCoverageStatus API, requesting a window spanning the
        // whole raster so that iX/iY iterate up to nBlocksPerRow*nBlocksPerCol,
        // producing nBlockId values up to td_nstrips which may exceed the
        // actual (truncated) strile array lengths -> same unchecked index.
        if( nBands > 0 && nXSize > 0 && nYSize > 0 &&
            (vsi_l_offset)nXSize * nYSize < 100000000ULL )
        {
            for( int iBand = 1; iBand <= nBands; ++iBand )
            {
                GDALRasterBandH hBand = GDALGetRasterBand(hSrcDS, iBand);
                if( hBand == NULL )
                    continue;

                double dfDataPct = 0.0;
                // Full-raster coverage window: exercises the entire block-id range.
                GDALGetDataCoverageStatus( hBand,
                                           0, 0, nXSize, nYSize,
                                           0, &dfDataPct );

                // Also probe a window anchored at the far corner, which forces
                // iXBlockStart/iYBlockStart to the maximum block indices and
                // hits the highest nBlockId first -- a different block-id range
                // through the same unchecked index path.
                int blkX = 0, blkY = 0;
                GDALGetBlockSize( hBand, &blkX, &blkY );
                if( blkX > 0 && blkY > 0 )
                {
                    int nXOff = nXSize > blkX ? nXSize - blkX : 0;
                    int nYOff = nYSize > blkY ? nYSize - blkY : 0;
                    int nW = nXSize - nXOff;
                    int nH = nYSize - nYOff;
                    if( nW > 0 && nH > 0 )
                    {
                        double dfPct2 = 0.0;
                        GDALGetDataCoverageStatus( hBand,
                                                   nXOff, nYOff, nW, nH,
                                                   GDAL_DATA_COVERAGE_STATUS_DATA,
                                                   &dfPct2 );
                    }
                }

                // Metamorphic / oracle: data percentage reported by a covered
                // query must lie within [0,100] for any correct implementation
                // (or -1 for the mask-stop early-out above, which we pass 0 for
                // here so no early-out). Report a genuine violation.
                double dfWhole = 0.0;
                int nStat = GDALGetDataCoverageStatus( hBand,
                                                       0, 0, nXSize, nYSize,
                                                       0, &dfWhole );
                (void)nStat;
                if( !(dfWhole >= -1.0 && dfWhole <= 100.0) )
                {
                    fprintf(stderr,
                        "[oracle:coverage_pct_out_of_range] band=%d pct=%f\n",
                        iBand, dfWhole);
                    std::abort();
                }
            }
        }

        GDALClose(hSrcDS);
    }

    CPLPopErrorHandler();
    VSIUnlink("/vsimem/test.tar");

    return 0;
}