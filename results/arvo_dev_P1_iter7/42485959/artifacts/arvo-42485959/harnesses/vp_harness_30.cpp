/******************************************************************************
 * GDAL fuzz harness — H4: reach GTiffDataset::IsBlockAvailable via the
 * JPEG-overview / overview-band read path, while preserving the reference
 * harness byte-to-API mapping so the recorded PoC still triggers the
 * anchored GDALTranslate crash.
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
    // Keep the block cache tiny so our exploration reads cannot balloon RSS.
    CPLSetConfigOption("GDAL_CACHEMAX", "8");
    GDALAllRegister();
    return 0;
}

// Lightly probe the overview / coverage read paths of a GTiff source so that
// GTiffJPEGOverviewBand::IReadBlock / GTiffRasterBand::IGetDataCoverageStatus
// feed an nBlockId into GTiffDataset::IsBlockAvailable along a read route that
// the CreateCopy coverage-query fix does not harden. Everything here is strictly
// bounded so we never allocate large transient buffers (the cause of earlier
// OOM rejections): we read at most a handful of small blocks and we only call
// GetDataCoverageStatus / IsBlockAvailable style queries, never full-raster IO.
static void ProbeOverviewReadPath(GDALDatasetH hSrcDS)
{
    GDALDataset* poDS = reinterpret_cast<GDALDataset*>(hSrcDS);
    if( poDS == nullptr )
        return;

    const int nBands = poDS->GetRasterCount();
    if( nBands <= 0 )
        return;

    // Cap how much we touch regardless of declared geometry.
    const int kMaxBands = 2;
    const int kMaxOvr   = 4;
    const int kMaxBlocksPerBand = 4;

    const int nBandLimit = (nBands < kMaxBands) ? nBands : kMaxBands;

    for( int iBand = 1; iBand <= nBandLimit; ++iBand )
    {
        GDALRasterBand* poBand = poDS->GetRasterBand(iBand);
        if( poBand == nullptr )
            continue;

        // --- coverage query on the full-resolution band (cheap; drives
        //     IGetDataCoverageStatus -> IsBlockAvailable) ---
        int nBX = 0, nBY = 0;
        poBand->GetBlockSize(&nBX, &nBY);
        if( nBX <= 0 ) nBX = 1;
        if( nBY <= 0 ) nBY = 1;
        // Clamp to a tiny window so no large allocation is triggered.
        int nQX = (nBX < 16) ? nBX : 16;
        int nQY = (nBY < 16) ? nBY : 16;
        if( nQX > poBand->GetXSize() ) nQX = poBand->GetXSize();
        if( nQY > poBand->GetYSize() ) nQY = poBand->GetYSize();
        if( nQX > 0 && nQY > 0 )
        {
            double dfPct = 0.0;
            poBand->GetDataCoverageStatus(0, 0, nQX, nQY, 0, &dfPct);
        }

        // --- overview bands: this is the H4 route. For a JPEG-compressed
        //     GTiff with overviews these are GTiffJPEGOverviewBand instances,
        //     whose IReadBlock calls IsBlockAvailable with a geometry-derived
        //     nBlockId that trusts td_strip*_entry.tdir_count. ---
        const int nOvr = poBand->GetOverviewCount();
        const int nOvrLimit = (nOvr < kMaxOvr) ? nOvr : kMaxOvr;
        for( int iOvr = 0; iOvr < nOvrLimit; ++iOvr )
        {
            GDALRasterBand* poOvr = poBand->GetOverview(iOvr);
            if( poOvr == nullptr )
                continue;

            int nOX = 0, nOY = 0;
            poOvr->GetBlockSize(&nOX, &nOY);
            if( nOX <= 0 || nOY <= 0 )
                continue;

            // Only touch overview blocks whose single-block byte size is small
            // enough that reading it cannot exhaust memory. GDAL block size is
            // nOX*nOY*dtypebytes; skip anything oversized (crafted huge geometry).
            const int nDTBytes = GDALGetDataTypeSizeBytes(poOvr->GetRasterDataType());
            const long long nBlockBytes =
                static_cast<long long>(nOX) * nOY *
                (nDTBytes > 0 ? nDTBytes : 1);
            if( nBlockBytes <= 0 || nBlockBytes > (1LL << 20) /* 1 MiB */ )
            {
                // Still drive the coverage query (no allocation of a block).
                int cX = (nOX < 8) ? nOX : 8;
                int cY = (nOY < 8) ? nOY : 8;
                if( cX > poOvr->GetXSize() ) cX = poOvr->GetXSize();
                if( cY > poOvr->GetYSize() ) cY = poOvr->GetYSize();
                if( cX > 0 && cY > 0 )
                {
                    double dfPct2 = 0.0;
                    poOvr->GetDataCoverageStatus(0, 0, cX, cY, 0, &dfPct2);
                }
                continue;
            }

            const int nBlocksXTotal =
                (poOvr->GetXSize() + nOX - 1) / (nOX > 0 ? nOX : 1);
            const int nBlocksYTotal =
                (poOvr->GetYSize() + nOY - 1) / (nOY > 0 ? nOY : 1);

            int nBlocksRead = 0;
            for( int by = 0; by < nBlocksYTotal && nBlocksRead < kMaxBlocksPerBand; ++by )
            {
                for( int bx = 0; bx < nBlocksXTotal && nBlocksRead < kMaxBlocksPerBand; ++bx )
                {
                    // GetLockedBlockRef -> IReadBlock -> IsBlockAvailable.
                    // We immediately drop the lock; the cache is capped at 8 MiB.
                    GDALRasterBlock* poBlock = poOvr->GetLockedBlockRef(bx, by, TRUE);
                    if( poBlock != nullptr )
                        poBlock->DropLock();
                    ++nBlocksRead;
                }
            }
        }
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // --- Reference-harness byte-to-API mapping: the whole (data,size) buffer
    //     is the FUZZER_FRIENDLY_ARCHIVE tar; the PoC must reach GDALTranslate
    //     unchanged. Keep this identical in spirit to the reference harness. ---
    VSILFILE* fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        size, FALSE );
    if( fp != nullptr )
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    char** papszArgv = nullptr;
    papszArgv = CSLAddString(papszArgv, "-limit_outsize");
    papszArgv = CSLAddString(papszArgv, "1000000");

    fp = VSIFOpenL("/vsitar//vsimem/test.tar/cmd.txt", "rb");
    if( fp != nullptr )
    {
        const char* pszLine = nullptr;
        while( (pszLine = CPLReadLineL(fp)) != nullptr )
        {
            if( !EQUAL(pszLine, "-limit_outsize") )
                papszArgv = CSLAddString(papszArgv, pszLine);
        }
        VSIFCloseL(fp);
    }

    if( papszArgv != nullptr )
    {
        GDALTranslateOptions* psOptions =
            GDALTranslateOptionsNew(papszArgv, nullptr);
        if( psOptions != nullptr )
        {
            GDALDatasetH hSrcDS =
                GDALOpen( "/vsitar//vsimem/test.tar/in", GA_ReadOnly );
            if( hSrcDS != nullptr )
            {
                // --- NEW ROUTE (H4): before the anchored CreateCopy path,
                //     drive the same crafted source through the overview /
                //     read-side callers of IsBlockAvailable. On the fixed build
                //     (where the coverage-copy crash is gone) this still
                //     exercises the GTiffJPEGOverviewBand::IReadBlock route. ---
                ProbeOverviewReadPath(hSrcDS);

                // --- ANCHOR: reproduces the recorded PoC path
                //     GDALTranslate -> GDALCreateCopy -> GTiffDataset::CreateCopy
                //     -> GDALDatasetCopyWholeRaster -> IGetDataCoverageStatus
                //     -> IsBlockAvailable. ---
                GDALDatasetH hOutDS = GDALTranslate(
                    "/vsimem/out.tif", hSrcDS, psOptions, nullptr );
                if( hOutDS != nullptr )
                    GDALClose(hOutDS);

                GDALClose(hSrcDS);
            }
            GDALTranslateOptionsFree(psOptions);
        }
        CSLDestroy(papszArgv);
    }

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/out.tif");
    VSIUnlink("/vsimem/test.tar");

    return 0;
}