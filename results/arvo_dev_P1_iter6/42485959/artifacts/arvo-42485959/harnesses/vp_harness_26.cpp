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
        // Allow large-ish overview dims without choking on memory.
        GDALAllRegister();
        bInit = true;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    // We hand the raw fuzz bytes straight to GDALOpen as a TIFF so libtiff's
    // directory parser (which the deferred-strile path relies on) sees the
    // real, fuzzer-controlled StripOffsets/StripByteCounts tag counts,
    // td_nstrips sizing, and (for JPEG) the overview IFD.  Rather than
    // reconstruct a full valid JPEG-in-TIFF header (which libtiff would
    // likely reject before we reach IsBlockAvailable), we prepend only the
    // fixed magic/version bytes that steer the parser into classic-TIFF mode
    // and splice the fuzzed bytes into the IFD/tag region, so the fuzzer
    // starts inside the TIFF dialect and can mutate the controlling fields.

    if( size < 16 )
        return 0;

    // Build a /vsimem TIFF: keep the fuzzer-provided bytes verbatim if they
    // already look like a TIFF (so the recorded PoC and real TIFF seeds work),
    // otherwise force a little-endian classic-TIFF header prefix so mutation
    // lands inside the parser.
    const bool bLooksLikeTiff =
        (size >= 4) &&
        ((data[0] == 'I' && data[1] == 'I' && data[2] == 0x2A && data[3] == 0x00) ||
         (data[0] == 'M' && data[1] == 'M' && data[2] == 0x00 && data[3] == 0x2A) ||
         (data[0] == 'I' && data[1] == 'I' && data[2] == 0x2B && data[3] == 0x00) ||
         (data[0] == 'M' && data[1] == 'M' && data[2] == 0x00 && data[3] == 0x2B));

    GByte* pabyBuf = nullptr;
    size_t nBufLen = 0;

    if( bLooksLikeTiff )
    {
        nBufLen = size;
        pabyBuf = static_cast<GByte*>(CPLMalloc(nBufLen));
        memcpy(pabyBuf, data, nBufLen);
    }
    else
    {
        // Little-endian classic TIFF header; first IFD offset from fuzz bytes.
        // Splice remainder of fuzz bytes after the header so the directory
        // structure (tag counts, types, strip arrays) is fuzzer-owned.
        static const GByte abyHdr[8] = {
            'I', 'I', 0x2A, 0x00,  // magic / version
            0x08, 0x00, 0x00, 0x00 // first IFD offset = 8
        };
        nBufLen = sizeof(abyHdr) + size;
        pabyBuf = static_cast<GByte*>(CPLMalloc(nBufLen));
        memcpy(pabyBuf, abyHdr, sizeof(abyHdr));
        memcpy(pabyBuf + sizeof(abyHdr), data, size);
        // Let the first IFD offset itself be partly fuzz-controlled so the
        // parser can be pointed at a crafted directory.
        pabyBuf[4] = data[0];
        pabyBuf[5] = data[1];
    }

    const char* pszMemFile = "/vsimem/h4_jpeg_ovr.tif";
    VSILFILE* fp = VSIFileFromMemBuffer(pszMemFile, pabyBuf, nBufLen, TRUE);
    if( fp == nullptr )
    {
        CPLFree(pabyBuf);
        return 0;
    }
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Open read-only: this is the eAccess==GA_ReadOnly, non-streaming path
    // that activates the deferred-strile optimization in IsBlockAvailable.
    GDALDatasetH hDS = GDALOpenEx(pszMemFile, GDAL_OF_RASTER | GDAL_OF_READONLY,
                                  nullptr, nullptr, nullptr);
    if( hDS != nullptr )
    {
        GDALDataset* poDS = static_cast<GDALDataset*>(hDS);
        const int nBands = poDS->GetRasterCount();

        for( int iBand = 1; iBand <= nBands && iBand <= 4; ++iBand )
        {
            GDALRasterBand* poBand = poDS->GetRasterBand(iBand);
            if( poBand == nullptr )
                continue;

            // --- New route: the JPEG-overview band path. ---
            // GetOverview(...) on a GTiff band with JPEG-compressed overviews
            // yields a GTiffJPEGOverviewBand; reading one of its blocks drives
            // GTiffJPEGOverviewBand::IReadBlock -> IsBlockAvailable with the
            // (possibly undersized) deferred strip arrays of the overview IFD.
            const int nOvr = poBand->GetOverviewCount();
            for( int iOvr = 0; iOvr < nOvr && iOvr < 8; ++iOvr )
            {
                GDALRasterBand* poOvr = poBand->GetOverview(iOvr);
                if( poOvr == nullptr )
                    continue;

                int nBXSize = 0, nBYSize = 0;
                poOvr->GetBlockSize(&nBXSize, &nBYSize);
                if( nBXSize <= 0 || nBYSize <= 0 )
                    continue;

                const int nXBlocks =
                    (poOvr->GetXSize() + nBXSize - 1) / nBXSize;
                const int nYBlocks =
                    (poOvr->GetYSize() + nBYSize - 1) / nBYSize;

                // Walk every block id on the overview band so that nBlockId
                // can exceed the overview IFD's strip/tile array sizing.
                for( int iY = 0; iY < nYBlocks && iY < 64; ++iY )
                {
                    for( int iX = 0; iX < nXBlocks && iX < 64; ++iX )
                    {
                        GDALRasterBlock* poBlock =
                            poOvr->GetLockedBlockRef(iX, iY, FALSE);
                        if( poBlock != nullptr )
                            poBlock->DropLock();
                    }
                }

                // Also drive a generic RasterIO read on the overview, which
                // reaches the same decode -> IsBlockAvailable chain.
                const int nRX = poOvr->GetXSize();
                const int nRY = poOvr->GetYSize();
                if( nRX > 0 && nRY > 0 &&
                    static_cast<GIntBig>(nRX) * nRY <= 1000000 )
                {
                    GByte* pabyScan =
                        static_cast<GByte*>(VSIMalloc(static_cast<size_t>(nRX)));
                    if( pabyScan != nullptr )
                    {
                        poOvr->RasterIO(GF_Read, 0, 0, nRX, 1,
                                        pabyScan, nRX, 1, GDT_Byte,
                                        0, 0, nullptr);
                        VSIFree(pabyScan);
                    }
                }
            }

            // Also exercise the main-band read path (IsBlockAvailable via
            // GTiffRasterBand::IReadBlock) for extra coverage of the region.
            {
                int nBXSize = 0, nBYSize = 0;
                poBand->GetBlockSize(&nBXSize, &nBYSize);
                if( nBXSize > 0 && nBYSize > 0 )
                {
                    const int nXBlocks =
                        (poBand->GetXSize() + nBXSize - 1) / nBXSize;
                    const int nYBlocks =
                        (poBand->GetYSize() + nBYSize - 1) / nBYSize;
                    for( int iY = 0; iY < nYBlocks && iY < 32; ++iY )
                    {
                        for( int iX = 0; iX < nXBlocks && iX < 32; ++iX )
                        {
                            GDALRasterBlock* poBlock =
                                poBand->GetLockedBlockRef(iX, iY, FALSE);
                            if( poBlock != nullptr )
                                poBlock->DropLock();
                        }
                    }
                }
            }
        }

        GDALClose(hDS);
    }

    CPLPopErrorHandler();
    VSIUnlink(pszMemFile);
    return 0;
}