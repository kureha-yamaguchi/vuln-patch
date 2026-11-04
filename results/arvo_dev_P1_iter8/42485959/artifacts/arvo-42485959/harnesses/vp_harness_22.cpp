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
        CPLSetConfigOption("GDAL_WMS_ABORT_CURL_REQUEST", "YES");
        // Keep the deferred strile load path active (DEFER_STRILE_LOAD)
        // which is where the short-array root cause lives.
        GDALAllRegister();
        bInit = true;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    if( size < 8 )
        return 0;

    // The reference harness treats (buf,len) as a FUZZER_FRIENDLY_ARCHIVE tar
    // containing "in" (the TIFF) and optional "cmd.txt". We keep that exact
    // bytes-to-container mapping so the recorded PoC remains a valid seed:
    // same VSIFileFromMemBuffer of the whole input as /vsimem tar, and we
    // GDALOpen "/vsitar//vsimem/.../in".
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/h7.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        static_cast<vsi_l_offset>(size), FALSE );
    if( fp != nullptr )
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Carve control bytes from the TAIL of the input so that libFuzzer can
    // mutate them without corrupting the TIFF header at the front (which the
    // tar/TIFF parser needs intact to reach the deferred-strile path).
    // These drive the read window / block indices that push nBlockId beyond
    // the short td_stripoffset array that _TIFFFillStrilesInternal populated.
    const uint8_t* tail = data + size - 8;
    const uint32_t ctlA =
        (static_cast<uint32_t>(tail[0]))       |
        (static_cast<uint32_t>(tail[1]) << 8)  |
        (static_cast<uint32_t>(tail[2]) << 16) |
        (static_cast<uint32_t>(tail[3]) << 24);
    const uint32_t ctlB =
        (static_cast<uint32_t>(tail[4]))       |
        (static_cast<uint32_t>(tail[5]) << 8)  |
        (static_cast<uint32_t>(tail[6]) << 16) |
        (static_cast<uint32_t>(tail[7]) << 24);

    GDALDatasetH hDS = nullptr;

    // NEW ROUTE: open the source directly and drive block loads via
    // GDALRasterIO / per-band RasterIO (IReadBlock -> LoadBlockBuf ->
    // IsBlockAvailable), rather than going through GDALTranslate/CreateCopy.
    try
    {
        hDS = GDALOpen( "/vsitar//vsimem/h7.tar/in", GA_ReadOnly );
    }
    catch(...)
    {
        CPLPopErrorHandler();
        VSIUnlink("/vsimem/h7.tar");
        return 0;
    }

    if( hDS == nullptr )
    {
        CPLPopErrorHandler();
        VSIUnlink("/vsimem/h7.tar");
        return 0;
    }

    try
    {
        const int nBands = GDALGetRasterCount(hDS);
        const int nXSize = GDALGetRasterXSize(hDS);
        const int nYSize = GDALGetRasterYSize(hDS);

        // Guard against degenerate / absurd rasters that would just make us
        // allocate huge buffers; still allow large dimensions so that the
        // block-id computation can exceed the short strip array.
        if( nBands >= 1 && nXSize > 0 && nYSize > 0 &&
            static_cast<int64_t>(nXSize) * nYSize < (1LL << 28) )
        {
            for( int iBand = 1; iBand <= nBands; ++iBand )
            {
                GDALRasterBandH hBand = GDALGetRasterBand(hDS, iBand);
                if( hBand == nullptr )
                    continue;

                int nBXS = 0, nBYS = 0;
                GDALGetBlockSize(hBand, &nBXS, &nBYS);
                if( nBXS <= 0 || nBYS <= 0 )
                    continue;

                const GDALDataType eDT = GDALGetRasterDataType(hBand);
                const int nDTSize = GDALGetDataTypeSizeBytes(eDT);
                if( nDTSize <= 0 )
                    continue;

                // Compute number of blocks in X/Y. We want to read blocks
                // towards the bottom/right so that the derived nBlockId is as
                // large as possible, maximising the chance of exceeding the
                // (short) deferred-strile strip array that LoadBlockBuf ->
                // IsBlockAvailable indexes.
                const int nBlocksPerRow = (nXSize + nBXS - 1) / nBXS;
                const int nBlocksPerCol = (nYSize + nBYS - 1) / nBYS;
                if( nBlocksPerRow <= 0 || nBlocksPerCol <= 0 )
                    continue;

                // Allocate one block buffer once per band.
                const size_t nBufBytes =
                    static_cast<size_t>(nBXS) *
                    static_cast<size_t>(nBYS) *
                    static_cast<size_t>(nDTSize);
                if( nBufBytes == 0 || nBufBytes > (64u * 1024u * 1024u) )
                    continue;

                void* pBuf = VSIMalloc(nBufBytes);
                if( pBuf == nullptr )
                    continue;

                // Pick a handful of block positions, biased to the far edge
                // (where block id is largest) and modulated by the fuzzer.
                for( int k = 0; k < 4; ++k )
                {
                    int iBX;
                    int iBY;
                    switch( k )
                    {
                        case 0:
                            // far corner block
                            iBX = nBlocksPerRow - 1;
                            iBY = nBlocksPerCol - 1;
                            break;
                        case 1:
                            // fuzzer-chosen block
                            iBX = static_cast<int>(ctlA % static_cast<uint32_t>(nBlocksPerRow));
                            iBY = static_cast<int>(ctlB % static_cast<uint32_t>(nBlocksPerCol));
                            break;
                        case 2:
                            // last row, fuzzer column
                            iBX = static_cast<int>(ctlB % static_cast<uint32_t>(nBlocksPerRow));
                            iBY = nBlocksPerCol - 1;
                            break;
                        default:
                            // fuzzer row, last column
                            iBX = nBlocksPerRow - 1;
                            iBY = static_cast<int>(ctlA % static_cast<uint32_t>(nBlocksPerCol));
                            break;
                    }
                    if( iBX < 0 ) iBX = 0;
                    if( iBY < 0 ) iBY = 0;

                    const int nXOff = iBX * nBXS;
                    const int nYOff = iBY * nBYS;
                    int nWinX = nBXS;
                    int nWinY = nBYS;
                    if( nXOff + nWinX > nXSize ) nWinX = nXSize - nXOff;
                    if( nYOff + nWinY > nYSize ) nWinY = nYSize - nYOff;
                    if( nWinX <= 0 || nWinY <= 0 )
                        continue;

                    // This RasterIO call drives GTiffRasterBand::IReadBlock ->
                    // GTiffDataset::LoadBlockBuf -> IsBlockAvailable with a
                    // block id derived from these coordinates (H7 route).
                    GDALRasterIO( hBand, GF_Read,
                                  nXOff, nYOff, nWinX, nWinY,
                                  pBuf, nWinX, nWinY,
                                  eDT, 0, 0 );
                }

                VSIFree(pBuf);
            }

            // Also exercise the data-coverage-status route on the first band:
            // GetDataCoverageStatus -> IGetDataCoverageStatus -> IsBlockAvailable
            // over the whole raster, so block ids sweep up to the maximum.
            {
                GDALRasterBandH hBand0 = GDALGetRasterBand(hDS, 1);
                if( hBand0 != nullptr )
                {
                    GDALRasterBand* poBand =
                        reinterpret_cast<GDALRasterBand*>(hBand0);
                    double dfPct = 0.0;
                    poBand->GetDataCoverageStatus(0, 0, nXSize, nYSize,
                                                  0, &dfPct);
                }
            }
        }
    }
    catch(...)
    {
        // library threw; treat as clean exit, not a harness fault.
        GDALClose(hDS);
        CPLPopErrorHandler();
        VSIUnlink("/vsimem/h7.tar");
        return 0;
    }

    GDALClose(hDS);
    CPLPopErrorHandler();
    VSIUnlink("/vsimem/h7.tar");
    return 0;
}