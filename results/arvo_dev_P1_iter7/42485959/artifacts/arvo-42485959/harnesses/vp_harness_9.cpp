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
        CPLSetConfigOption("CPL_TMPDIR", "/tmp");
        CPLSetConfigOption("GDAL_WMS_ABORT_CURL_REQUEST", "YES");
        // Encourage JPEG + overview code paths
        CPLSetConfigOption("GTIFF_DIRECT_IO", "NO");
        CPLSetConfigOption("GTIFF_VIRTUAL_MEM_IO", "NO");
        GDALAllRegister();
        bInit = true;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    // Keep the reference harness' bytes-to-API mapping: the whole buffer is a
    // FUZZER_FRIENDLY_ARCHIVE tar, and the member named "in" is the GTiff.
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        static_cast<vsi_l_offset>(size), FALSE );
    if( fp == nullptr )
        return 0;
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hSrcDS = GDALOpen( "/vsitar//vsimem/test.tar/in", GA_ReadOnly );
    if( hSrcDS == nullptr )
    {
        CPLPopErrorHandler();
        VSIUnlink("/vsimem/test.tar");
        return 0;
    }

    GDALDataset* poSrcDS = reinterpret_cast<GDALDataset*>(hSrcDS);

    const int nBands = poSrcDS->GetRasterCount();
    const int nXS = poSrcDS->GetRasterXSize();
    const int nYS = poSrcDS->GetRasterYSize();

    // Guard against pathological sizes (do not clamp controlling tag fields,
    // just avoid wasting time on absurd raster geometry).
    if( nBands > 0 && nBands <= 64 && nXS > 0 && nYS > 0 &&
        (static_cast<int64_t>(nXS) * nYS) < (64LL * 1024 * 1024) )
    {
        for( int iBand = 1; iBand <= nBands; ++iBand )
        {
            GDALRasterBand* poBand = poSrcDS->GetRasterBand(iBand);
            if( poBand == nullptr )
                continue;

            // ROUTE A (H4): drive the JPEG-overview band read path.
            // GTiffJPEGOverviewBand::IReadBlock is reached through the
            // overview band of a JPEG-compressed GTiff with internal
            // reduced-resolution IFDs. GetOverview()->ReadBlock() dispatches
            // through the band vtable into that IReadBlock, which calls
            // IsBlockAvailable with an nBlockId derived from overview block
            // geometry while trusting the on-disk strip/tile count tags.
            const int nOvr = poBand->GetOverviewCount();
            for( int iOvr = 0; iOvr < nOvr && iOvr < 32; ++iOvr )
            {
                GDALRasterBand* poOvr = poBand->GetOverview(iOvr);
                if( poOvr == nullptr )
                    continue;

                int nBXS = 0, nBYS = 0;
                poOvr->GetBlockSize(&nBXS, &nBYS);
                if( nBXS <= 0 || nBYS <= 0 )
                    continue;

                const int nOvrXS = poOvr->GetXSize();
                const int nOvrYS = poOvr->GetYSize();
                if( nOvrXS <= 0 || nOvrYS <= 0 )
                    continue;

                const int nBlocksPerRow = (nOvrXS + nBXS - 1) / nBXS;
                const int nBlocksPerCol = (nOvrYS + nBYS - 1) / nBYS;
                if( nBlocksPerRow <= 0 || nBlocksPerCol <= 0 )
                    continue;

                // Iterate blocks of the overview band so the oversized strip/
                // tile count tags let a "valid" nBlockId index past the
                // actually-allocated strile arrays inside IsBlockAvailable.
                const int nMaxBlocks = 4096;
                int nDone = 0;
                for( int by = 0; by < nBlocksPerCol && nDone < nMaxBlocks; ++by )
                {
                    for( int bx = 0; bx < nBlocksPerRow && nDone < nMaxBlocks;
                         ++bx, ++nDone )
                    {
                        // ReadBlock -> IReadBlock (overview band) -> IsBlockAvailable
                        poOvr->ReadBlock(bx, by, nullptr);
                    }
                }
            }

            // ROUTE B: GetMetadataItem on the band in the TIFF/BLOCK_OFFSET
            // style domains is another, independent caller of IsBlockAvailable
            // that parses an nBlockId from the key and shares the same
            // count-vs-allocation assumption. Probe a few block offsets/sizes.
            {
                // Pick a handful of block ids from the fuzz bytes so the
                // fuzzer controls which indices get queried.
                for( int k = 0; k < 8; ++k )
                {
                    unsigned idx = 0;
                    if( size >= static_cast<size_t>((k + 1) * 4) )
                    {
                        const uint8_t* p = data + k * 4;
                        idx = (static_cast<unsigned>(p[0])) |
                              (static_cast<unsigned>(p[1]) << 8) |
                              (static_cast<unsigned>(p[2]) << 16) |
                              (static_cast<unsigned>(p[3]) << 24);
                    }
                    else
                    {
                        idx = static_cast<unsigned>(k);
                    }

                    char szName[64];
                    snprintf(szName, sizeof(szName), "BLOCK_OFFSET_%u_0", idx);
                    poBand->GetMetadataItem(szName, "TIFF");

                    snprintf(szName, sizeof(szName), "BLOCK_SIZE_%u_0", idx);
                    poBand->GetMetadataItem(szName, "TIFF");
                }
            }

            // ROUTE C: also drive the base-resolution band read path
            // (GTiffRasterBand::IReadBlock / GTiffOddBitsBand::IReadBlock),
            // another IsBlockAvailable caller, with a few geometry-derived
            // block ids so the fuzzer can push nBlockId toward the declared
            // tag count.
            {
                int nBXS = 0, nBYS = 0;
                poBand->GetBlockSize(&nBXS, &nBYS);
                if( nBXS > 0 && nBYS > 0 )
                {
                    const int nBPR = (nXS + nBXS - 1) / nBXS;
                    const int nBPC = (nYS + nBYS - 1) / nBYS;
                    if( nBPR > 0 && nBPC > 0 )
                    {
                        const int nMaxBlocks = 2048;
                        int nDone = 0;
                        for( int by = 0; by < nBPC && nDone < nMaxBlocks; ++by )
                        {
                            for( int bx = 0; bx < nBPR && nDone < nMaxBlocks;
                                 ++bx, ++nDone )
                            {
                                poBand->ReadBlock(bx, by, nullptr);
                            }
                        }
                    }
                }
            }
        }
    }

    GDALClose(hSrcDS);
    CPLPopErrorHandler();
    VSIUnlink("/vsimem/test.tar");
    return 0;
}