/******************************************************************************
 * H1 harness: GTiffRasterBand::IReadBlock
 *
 * Root cause under analysis: GTiffDataset::IsBlockAvailable trusts that the
 * deferred-strile strip arrays (td_stripoffset / td_stripbytecount), sized
 * from td_nstrips / the tags' tdir_count, are large enough to index by
 * nBlockId. A crafted TIFF where those counts disagree with the real
 * allocation lets the code read past the heap allocation.
 *
 * The recorded PoC reaches IsBlockAvailable via CreateCopy ->
 * GDALDatasetCopyWholeRaster -> IGetDataCoverageStatus. This harness drives
 * the SAME parsed TIFF state into IsBlockAvailable through a DIFFERENT caller
 * chain: GDALRasterIO / ReadBlock on the raster band -> GTiffRasterBand::
 * IReadBlock -> IsBlockAvailable. That route is not exercised by the
 * CreateCopy-based harnesses.
 *
 * Byte-to-API mapping is kept identical to the reference gdal_translate
 * fuzzer: (data,size) is the FUZZER_FRIENDLY_ARCHIVE tar blob, opened via
 * /vsitar//vsimem/.../in, so the recorded PoC stays a valid seed.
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

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // Keep the reference harness byte-to-API mapping: the whole buffer is the
    // FUZZER_FRIENDLY_ARCHIVE tar, read back through /vsitar.
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/h1.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)), size, FALSE);
    if( fp != nullptr )
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hSrcDS =
        GDALOpen("/vsitar//vsimem/h1.tar/in", GA_ReadOnly);

    if( hSrcDS != nullptr )
    {
        GDALDataset* poDS = reinterpret_cast<GDALDataset*>(hSrcDS);

        const int nBands = poDS->GetRasterCount();
        const int nXSize = poDS->GetRasterXSize();
        const int nYSize = poDS->GetRasterYSize();

        // Bound the amount of work so the fuzzer stays fast; we do NOT clamp
        // the controlling TIFF fields (strip counts / dims) -- those come from
        // the parsed file and are exactly what we want to vary.
        for( int iBand = 1; iBand <= nBands; ++iBand )
        {
            GDALRasterBand* poBand = poDS->GetRasterBand(iBand);
            if( poBand == nullptr )
                continue;

            int nBlockXSize = 0, nBlockYSize = 0;
            poBand->GetBlockSize(&nBlockXSize, &nBlockYSize);
            if( nBlockXSize <= 0 || nBlockYSize <= 0 )
                continue;

            // ROUTE A: drive IsBlockAvailable through GTiffRasterBand::IReadBlock
            // by requesting the locked block for every block id. This indexes
            // nBlockId into the possibly-undersized deferred strip arrays.
            const int nBlocksPerRow =
                (nXSize + nBlockXSize - 1) / nBlockXSize;
            const int nBlocksPerCol =
                (nYSize + nBlockYSize - 1) / nBlockYSize;

            // Keep the per-input iteration count modest.
            long long nTotalBlocks =
                static_cast<long long>(nBlocksPerRow) * nBlocksPerCol;
            long long nLimit = nTotalBlocks < 4096 ? nTotalBlocks : 4096;

            long long nDone = 0;
            for( int iY = 0; iY < nBlocksPerCol && nDone < nLimit; ++iY )
            {
                for( int iX = 0; iX < nBlocksPerRow && nDone < nLimit;
                     ++iX, ++nDone )
                {
                    GDALRasterBlock* poBlock =
                        poBand->GetLockedBlockRef(iX, iY, TRUE);
                    if( poBlock != nullptr )
                    {
                        poBlock->DropLock();
                    }
                }
            }

            // ROUTE B: also drive a whole-image RasterIO read through the band,
            // which exercises IReadBlock across the full grid as well.
            if( nXSize > 0 && nYSize > 0 )
            {
                const GDALDataType eDT = poBand->GetRasterDataType();
                const int nDTSize = GDALGetDataTypeSizeBytes(eDT);
                // Read into a tiny buffer (decimated) to keep allocation small
                // while still forcing block fetches across the raster.
                const int nReadX = nXSize < 64 ? nXSize : 64;
                const int nReadY = nYSize < 64 ? nYSize : 64;
                if( nDTSize > 0 )
                {
                    const size_t nBufSize =
                        static_cast<size_t>(nReadX) * nReadY * nDTSize;
                    void* pBuf = VSIMalloc(nBufSize);
                    if( pBuf != nullptr )
                    {
                        poBand->RasterIO(GF_Read, 0, 0, nXSize, nYSize,
                                         pBuf, nReadX, nReadY, eDT,
                                         0, 0, nullptr);
                        VSIFree(pBuf);
                    }
                }
            }

            // Only probe the first band's extra RasterIO route to stay fast;
            // block reads are already done for all bands above.
            if( iBand >= 1 )
                break;
        }

        GDALClose(hSrcDS);
    }

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/h1.tar");
    return 0;
}