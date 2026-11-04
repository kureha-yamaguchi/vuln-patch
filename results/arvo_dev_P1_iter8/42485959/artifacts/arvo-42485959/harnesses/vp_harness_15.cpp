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

// H5: Drive a JPEG-in-TIFF (optionally with overviews) through GDALOpen and
// then query overview bands / block coverage, reaching
// GTiffJPEGOverviewBand::IReadBlock -> GTiffDataset::IsBlockAvailable with a
// block id derived from raster geometry, which can index past the
// deferred-strile strip arrays.

static void EnsureInit()
{
    static bool bInit = false;
    if( !bInit )
    {
        CPLSetConfigOption("GDAL_DATA", "/tmp");
        CPLSetConfigOption("CPL_TMPDIR", "/tmp");
        CPLSetConfigOption("GDAL_WMS_ABORT_CURL_REQUEST", "YES");
        // Force deferred strile loading path (DEFER_STRILE_LOAD).
        CPLSetConfigOption("GDAL_TIFF_DEFER_STRILE_LOAD", "YES");
        GDALAllRegister();
        bInit = true;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    if( size < 16 )
        return 0;

    // The fuzz bytes ARE the TIFF container. We let the fuzzer own the
    // StripOffsets/StripByteCount tag counts/types, overview IFDs, JPEG
    // tables, etc. We only emit the input into /vsimem and route it through
    // the overview / coverage-status read paths that libFuzzer's generic
    // translate harness does not exercise.
    //
    // To steer the fuzzer towards the JPEG+TIFF dialect, if the first bytes
    // don't already look like a TIFF magic, we splice a little-endian TIFF
    // header in front of the payload; otherwise we pass the raw bytes so a
    // recorded PoC TIFF seeds this harness unchanged.

    const bool bLooksTiff =
        (size >= 4) &&
        ((data[0] == 'I' && data[1] == 'I' && data[2] == 42 && data[3] == 0) ||
         (data[0] == 'M' && data[1] == 'M' && data[2] == 0 && data[3] == 42));

    GByte* pabyBuf = nullptr;
    size_t nBufSize = 0;

    if( bLooksTiff )
    {
        nBufSize = size;
        pabyBuf = static_cast<GByte*>(CPLMalloc(nBufSize));
        memcpy(pabyBuf, data, nBufSize);
    }
    else
    {
        // Emit a classic little-endian TIFF header, then append the fuzz
        // payload. The first IFD offset points just past the header; the
        // fuzzer must then supply the IFD bytes in the payload.
        static const GByte kHdr[8] = {
            'I', 'I', 42, 0, 8, 0, 0, 0
        };
        nBufSize = sizeof(kHdr) + size;
        pabyBuf = static_cast<GByte*>(CPLMalloc(nBufSize));
        memcpy(pabyBuf, kHdr, sizeof(kHdr));
        memcpy(pabyBuf + sizeof(kHdr), data, size);
    }

    const char* pszFilename = "/vsimem/h5_jpeg_ovr.tif";
    VSILFILE* fp = VSIFileFromMemBuffer(pszFilename, pabyBuf, nBufSize, TRUE);
    if( fp == nullptr )
    {
        CPLFree(pabyBuf);
        return 0;
    }
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hDS = GDALOpen(pszFilename, GA_ReadOnly);
    if( hDS != nullptr )
    {
        GDALDataset* poDS = reinterpret_cast<GDALDataset*>(hDS);

        const int nBands = poDS->GetRasterCount();
        for( int iBand = 1; iBand <= nBands && iBand <= 4; ++iBand )
        {
            GDALRasterBand* poBand = poDS->GetRasterBand(iBand);
            if( poBand == nullptr )
                continue;

            // Route A: GetDataCoverageStatus -> IGetDataCoverageStatus ->
            // IsBlockAvailable on the full-resolution band.
            {
                double dfPct = 0.0;
                poBand->GetDataCoverageStatus(
                    0, 0,
                    poBand->GetXSize(), poBand->GetYSize(),
                    0, &dfPct);
            }

            // Route B (H5): iterate overview bands and read a block from
            // each, so GTiffJPEGOverviewBand::IReadBlock is reached (which
            // itself calls IsBlockAvailable with a block id derived from
            // overview geometry).
            const int nOvr = poBand->GetOverviewCount();
            for( int iOvr = 0; iOvr < nOvr && iOvr < 4; ++iOvr )
            {
                GDALRasterBand* poOvr = poBand->GetOverview(iOvr);
                if( poOvr == nullptr )
                    continue;

                int nBXSize = 0, nBYSize = 0;
                poOvr->GetBlockSize(&nBXSize, &nBYSize);
                if( nBXSize <= 0 || nBYSize <= 0 )
                    continue;

                const int nBlocksPerRow =
                    (poOvr->GetXSize() + nBXSize - 1) / nBXSize;
                const int nBlocksPerCol =
                    (poOvr->GetYSize() + nBYSize - 1) / nBYSize;

                // Read the last block (highest block id) to best trigger the
                // out-of-range indexing against a short deferred strip array.
                if( nBlocksPerRow > 0 && nBlocksPerCol > 0 )
                {
                    GDALRasterBlock* poBlk =
                        poOvr->GetLockedBlockRef(nBlocksPerRow - 1,
                                                 nBlocksPerCol - 1,
                                                 TRUE);
                    if( poBlk != nullptr )
                        poBlk->DropLock();
                }

                // Also coverage on the overview band.
                double dfPct = 0.0;
                poOvr->GetDataCoverageStatus(
                    0, 0,
                    poOvr->GetXSize(), poOvr->GetYSize(),
                    0, &dfPct);
            }
        }

        GDALClose(hDS);
    }

    CPLPopErrorHandler();

    VSIUnlink(pszFilename);

    return 0;
}