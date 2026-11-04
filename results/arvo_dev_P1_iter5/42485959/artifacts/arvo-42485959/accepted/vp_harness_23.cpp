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
    static bool bInit = false;
    if( !bInit )
    {
        int argc = 1;
        char* arg0 = const_cast<char*>("gdal_translate_fuzzer");
        char* argv_[2] = { arg0, nullptr };
        char** argv = argv_;
        LLVMFuzzerInitialize(&argc, &argv);
        bInit = true;
    }

    // Keep the reference harness's byte-to-API mapping for the PoC:
    // the whole buffer is a FUZZER_FRIENDLY_ARCHIVE ("tar") placed in
    // /vsimem, and the embedded member "in" is opened via /vsitar.
    // The PoC crashes when the parsed TIFF's strile tag tdir_count
    // exceeds the truncated td_stripoffset/td_stripbytecount arrays.
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        size, FALSE );
    if( fp )
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // DIVERGE: instead of GDALTranslate/CreateCopy (which reaches
    // IsBlockAvailable via IGetDataCoverageStatus during the coverage
    // scan), open the dataset read-only and force raster block loads
    // so IsBlockAvailable is reached through GTiffRasterBand::IReadBlock.
    GDALDatasetH hDS = GDALOpen( "/vsitar//vsimem/test.tar/in", GA_ReadOnly );
    if( hDS != nullptr )
    {
        const int nBands = GDALGetRasterCount(hDS);
        for( int iBand = 1; iBand <= nBands && iBand <= 4; ++iBand )
        {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, iBand);
            if( hBand == nullptr )
                continue;

            int nBXSize = 0, nBYSize = 0;
            GDALGetBlockSize(hBand, &nBXSize, &nBYSize);
            if( nBXSize <= 0 || nBYSize <= 0 )
                continue;

            const int nBandXSize = GDALGetRasterBandXSize(hBand);
            const int nBandYSize = GDALGetRasterBandYSize(hBand);
            if( nBandXSize <= 0 || nBandYSize <= 0 )
                continue;

            const int nBlocksPerRow = (nBandXSize + nBXSize - 1) / nBXSize;
            const int nBlocksPerCol = (nBandYSize + nBYSize - 1) / nBYSize;

            // Bound total block-read work so the harness stays fast.
            long long nTotalBlocks =
                static_cast<long long>(nBlocksPerRow) * nBlocksPerCol;
            if( nTotalBlocks <= 0 || nTotalBlocks > 4096 )
            {
                // Too many blocks: still probe a handful of edge blocks,
                // which is enough to drive IReadBlock -> IsBlockAvailable
                // for the highest block ids (where the truncated strile
                // arrays are indexed out of bounds).
                const int probes[] = { 0,
                                       nBlocksPerRow - 1,
                                       nBlocksPerCol - 1,
                                       0 };
                for( int p = 0; p < 4; ++p )
                {
                    int iBX = (p == 1 || p == 3)
                                  ? (nBlocksPerRow > 0 ? nBlocksPerRow - 1 : 0)
                                  : 0;
                    int iBY = (p >= 2)
                                  ? (nBlocksPerCol > 0 ? nBlocksPerCol - 1 : 0)
                                  : 0;
                    (void)probes;
                    GDALReadBlock(hBand, iBX, iBY, nullptr);
                }
                continue;
            }

            // Walk every block: each GDALReadBlock drives
            // GTiffRasterBand::IReadBlock, which calls
            // IsBlockAvailable(nBlockId) with nBlockId up to the number
            // of blocks -- hitting the unchecked index into the
            // truncated td_stripoffset/td_stripbytecount arrays.
            for( int iBY = 0; iBY < nBlocksPerCol; ++iBY )
            {
                for( int iBX = 0; iBX < nBlocksPerRow; ++iBX )
                {
                    GDALReadBlock(hBand, iBX, iBY, nullptr);
                }
            }

            // Also exercise the RasterIO path, another route into
            // IReadBlock, over the full extent (bounded by block count).
            {
                const int nRIOX =
                    nBandXSize > 256 ? 256 : nBandXSize;
                const int nRIOY =
                    nBandYSize > 256 ? 256 : nBandYSize;
                if( nRIOX > 0 && nRIOY > 0 )
                {
                    size_t nBufSize =
                        static_cast<size_t>(nRIOX) * nRIOY;
                    void* pBuf = VSIMalloc(nBufSize);
                    if( pBuf )
                    {
                        GDALRasterIO(hBand, GF_Read,
                                     0, 0, nRIOX, nRIOY,
                                     pBuf, nRIOX, nRIOY,
                                     GDT_Byte, 0, 0);
                        VSIFree(pBuf);
                    }
                }
            }

            // Metamorphic oracle: GetDataCoverageStatus and reading the
            // same region must agree about band accessibility in the
            // trivial sense that querying coverage must not report "data"
            // for a block whose read errored out. We only assert the
            // weakest invariant that any correct implementation upholds:
            // coverage status flags are a subset of the defined bits.
            {
                int nStatus = GDALGetDataCoverageStatus(
                    hBand, 0, 0,
                    nBandXSize < nBXSize ? nBandXSize : nBXSize,
                    nBandYSize < nBYSize ? nBandYSize : nBYSize,
                    0, nullptr);
                const int kAllBits =
                    GDAL_DATA_COVERAGE_STATUS_UNIMPLEMENTED |
                    GDAL_DATA_COVERAGE_STATUS_DATA |
                    GDAL_DATA_COVERAGE_STATUS_EMPTY;
                if( nStatus != 0 && (nStatus & ~kAllBits) != 0 )
                {
                    fprintf(stderr,
                        "[oracle:coverage-bits] unexpected status bits 0x%x\n",
                        nStatus);
                    std::abort();
                }
            }
        }

        GDALClose(hDS);
    }

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/test.tar");

    return 0;
}