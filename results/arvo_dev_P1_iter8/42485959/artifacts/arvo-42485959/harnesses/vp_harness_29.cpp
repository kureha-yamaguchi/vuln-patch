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
        CPLSetConfigOption("GDAL_PDF_RENDERING_OPTIONS", "RASTER,VECTOR");
        GDALAllRegister();
        bInit = true;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    // The reference harness maps the raw bytes to a FUZZER_FRIENDLY_ARCHIVE
    // (.tar) containing a member "in" which is the source dataset and an
    // optional "cmd.txt".  We keep that exact bytes-to-API mapping so the
    // recorded PoC remains a valid seed, but we diverge by driving the opened
    // source dataset directly through the band read path (IReadBlock via
    // RasterIO) instead of (only) through GDALTranslate/CreateCopy.

    if( size < 4 )
        return 0;

    // Carve a few controlling bytes for the read-window selection. These are
    // explicitly handed the whole range so the fuzzer can push block ids past
    // the deferred-strile array length.
    const uint32_t ctrlA = static_cast<uint32_t>(data[0]);
    const uint32_t ctrlB = static_cast<uint32_t>(data[1]);
    const uint32_t ctrlC = static_cast<uint32_t>(data[2]);
    const uint32_t ctrlD = static_cast<uint32_t>(data[3]);

    const char* osArchive = "/vsimem/h1_test.tar";

    VSILFILE* fp = VSIFileFromMemBuffer(
        osArchive,
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        static_cast<vsi_l_offset>(size), FALSE );
    if( fp != NULL )
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hSrcDS = NULL;
    try
    {
        hSrcDS = GDALOpen( "/vsitar//vsimem/h1_test.tar/in", GA_ReadOnly );
    }
    catch(...)
    {
        CPLPopErrorHandler();
        VSIUnlink(osArchive);
        return 0;
    }

    if( hSrcDS == NULL )
    {
        CPLPopErrorHandler();
        VSIUnlink(osArchive);
        return 0;
    }

    try
    {
        GDALDataset* poSrcDS = reinterpret_cast<GDALDataset*>(hSrcDS);

        const int nBands = poSrcDS->GetRasterCount();
        const int nXSize = poSrcDS->GetRasterXSize();
        const int nYSize = poSrcDS->GetRasterYSize();

        // Guard against degenerate / enormous sizes to keep each exec fast and
        // to avoid OOM that is not the bug we hunt.
        if( nBands >= 1 && nXSize > 0 && nYSize > 0 &&
            static_cast<int64_t>(nXSize) * nYSize < 64LL * 1024 * 1024 )
        {
            for( int iBand = 1; iBand <= nBands && iBand <= 4; ++iBand )
            {
                GDALRasterBand* poBand = poSrcDS->GetRasterBand(iBand);
                if( poBand == NULL )
                    continue;

                int nBlockXSize = 0;
                int nBlockYSize = 0;
                poBand->GetBlockSize(&nBlockXSize, &nBlockYSize);
                if( nBlockXSize <= 0 || nBlockYSize <= 0 )
                    continue;

                const int nBlocksPerRow =
                    (nXSize + nBlockXSize - 1) / nBlockXSize;
                const int nBlocksPerCol =
                    (nYSize + nBlockYSize - 1) / nBlockYSize;
                if( nBlocksPerRow <= 0 || nBlocksPerCol <= 0 )
                    continue;

                const GDALDataType eDT = poBand->GetRasterDataType();
                const int nDTSize = GDALGetDataTypeSizeBytes(eDT);
                if( nDTSize <= 0 )
                    continue;

                // ROUTE 1 (new): drive IReadBlock directly via GetLockedBlockRef
                // for fuzzer-chosen block coordinates spanning the whole grid,
                // including the very last block which — on a deferred-strile
                // file whose StripOffsets/StripByteCount tag counts exceed the
                // actually-filled strip array — is the block that indexes past
                // the heap allocation inside IsBlockAvailable.
                {
                    // Deterministically derived block indices + the extremes.
                    int probes[4];
                    probes[0] = static_cast<int>(ctrlA % static_cast<uint32_t>(nBlocksPerRow));
                    probes[1] = static_cast<int>(ctrlB % static_cast<uint32_t>(nBlocksPerCol));
                    probes[2] = nBlocksPerRow - 1; // last column
                    probes[3] = nBlocksPerCol - 1; // last row

                    const int bx[2] = { probes[0], probes[2] };
                    const int by[2] = { probes[1], probes[3] };

                    for( int ix = 0; ix < 2; ++ix )
                    {
                        for( int iy = 0; iy < 2; ++iy )
                        {
                            int nBX = bx[ix];
                            int nBY = by[iy];
                            if( nBX < 0 || nBY < 0 )
                                continue;
                            GDALRasterBlock* poBlock =
                                poBand->GetLockedBlockRef(nBX, nBY, FALSE);
                            if( poBlock != NULL )
                                poBlock->DropLock();
                        }
                    }
                }

                // ROUTE 2 (new): drive the whole-raster read through the public
                // C RasterIO entry point reading one block-sized window chosen
                // by the fuzzer.  This reaches IReadBlock from a different
                // caller than GetLockedBlockRef.
                {
                    int nXOff = static_cast<int>(
                        (ctrlC % static_cast<uint32_t>(nBlocksPerRow)) )
                        * nBlockXSize;
                    int nYOff = static_cast<int>(
                        (ctrlD % static_cast<uint32_t>(nBlocksPerCol)) )
                        * nBlockYSize;
                    if( nXOff < 0 ) nXOff = 0;
                    if( nYOff < 0 ) nYOff = 0;
                    if( nXOff >= nXSize ) nXOff = nXSize - 1;
                    if( nYOff >= nYSize ) nYOff = nYSize - 1;

                    int nWinX = nBlockXSize;
                    int nWinY = nBlockYSize;
                    if( nXOff + nWinX > nXSize ) nWinX = nXSize - nXOff;
                    if( nYOff + nWinY > nYSize ) nWinY = nYSize - nYOff;

                    if( nWinX > 0 && nWinY > 0 )
                    {
                        const size_t nBufSize =
                            static_cast<size_t>(nWinX) *
                            static_cast<size_t>(nWinY) *
                            static_cast<size_t>(nDTSize);
                        if( nBufSize > 0 && nBufSize < 16 * 1024 * 1024 )
                        {
                            void* pBuf = VSIMalloc(nBufSize);
                            if( pBuf != NULL )
                            {
                                GDALRasterIO( poBand, GF_Read,
                                              nXOff, nYOff, nWinX, nWinY,
                                              pBuf, nWinX, nWinY,
                                              eDT, 0, 0 );
                                VSIFree(pBuf);
                            }
                        }
                    }
                }

                // ROUTE 3: also exercise the data-coverage-status helper (the
                // original crash's frame #1) directly on a fuzzer-chosen window,
                // which likewise funnels into IsBlockAvailable.
                {
                    int nXOff = static_cast<int>(ctrlA) % nXSize;
                    int nYOff = static_cast<int>(ctrlB) % nYSize;
                    if( nXOff < 0 ) nXOff += nXSize;
                    if( nYOff < 0 ) nYOff += nYSize;

                    int nWX = (static_cast<int>(ctrlC) % nXSize) + 1;
                    int nWY = (static_cast<int>(ctrlD) % nYSize) + 1;
                    if( nXOff + nWX > nXSize ) nWX = nXSize - nXOff;
                    if( nYOff + nWY > nYSize ) nWY = nYSize - nYOff;

                    if( nWX > 0 && nWY > 0 )
                    {
                        double dfPct = 0.0;
                        int nStatus = poBand->GetDataCoverageStatus(
                            nXOff, nYOff, nWX, nWY, 0, &dfPct);

                        // ORACLE: GetDataCoverageStatus must report a coherent
                        // percentage for any correct implementation: when it
                        // claims there is DATA in a non-empty window the
                        // reported data percentage cannot be negative, and when
                        // it claims the window is entirely EMPTY the percentage
                        // cannot exceed 100.  A short/overflowed strip array
                        // that is mis-accounted could produce an impossible
                        // value even if the raw read happened not to fault.
                        if( nStatus != 0 )
                        {
                            if( dfPct < -1.5 || dfPct > 100.5 )
                            {
                                fprintf(stderr,
                                    "[oracle:coverage_pct] impossible data "
                                    "coverage pct=%f status=%d win=%d,%d,%d,%d\n",
                                    dfPct, nStatus, nXOff, nYOff, nWX, nWY);
                                std::abort();
                            }
                        }
                    }
                }
            }
        }
    }
    catch(...)
    {
        GDALClose(hSrcDS);
        CPLPopErrorHandler();
        VSIUnlink(osArchive);
        return 0;
    }

    GDALClose(hSrcDS);
    CPLPopErrorHandler();
    VSIUnlink(osArchive);
    return 0;
}