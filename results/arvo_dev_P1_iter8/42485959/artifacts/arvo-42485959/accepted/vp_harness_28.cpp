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
        CPLSetConfigOption("GDAL_WMS_ABORT_CURL_REQUEST", "YES");
        // Make sure deferred strile load path is live and raster sizes
        // are bounded so we stay fast.
        GDALAllRegister();
        bInit = true;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    if( size < 8 )
        return 0;

    // Anchor: the PoC is a FUZZER_FRIENDLY_ARCHIVE containing an "in" TIFF.
    // Keep the exact bytes-to-API mapping of the reference harness: the whole
    // (data,size) buffer is the in-memory tar; /vsitar//vsimem/.../in is the
    // source dataset. We do NOT re-encode it.
    const char* pszTar = "/vsimem/h9_copywhole.tar";
    const char* pszSrc = "/vsitar//vsimem/h9_copywhole.tar/in";

    VSILFILE* fpTar = VSIFileFromMemBuffer(
        pszTar,
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        static_cast<vsi_l_offset>(size), FALSE );
    if( fpTar == NULL )
        return 0;
    VSIFCloseL(fpTar);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hSrcDS = NULL;
    try
    {
        hSrcDS = GDALOpen( pszSrc, GA_ReadOnly );
    }
    catch(...)
    {
        CPLPopErrorHandler();
        VSIUnlink(pszTar);
        return 0;
    }

    if( hSrcDS == NULL )
    {
        CPLPopErrorHandler();
        VSIUnlink(pszTar);
        return 0;
    }

    // --- Carve controlling knobs from the FIRST bytes of the fuzz input ---
    // These do NOT alter how the source is parsed (the tar bytes drive that);
    // they steer which CreateCopy/CopyWholeRaster branch the destination takes:
    //   - TILED yes/no  (strip vs tile write path, H3 vs H4 neighbours)
    //   - a NODATA value set (enables the empty-block optimisation that calls
    //     IsBlockAvailable through IGetDataCoverageStatus / coverage loop)
    //   - SPARSE_OK to force per-block coverage probing
    // Give libFuzzer the whole range; do not clamp to "safe".
    const uint8_t knob0 = data[0];
    const uint8_t knob1 = data[1];
    const uint8_t knob2 = data[2];

    // Drive the sibling route FIRST on the fixed build: directly interrogate
    // IGetDataCoverageStatus over the whole raster via the public
    // GDALDataset::GetRasterBand / GetDataCoverageStatus API. This exercises
    // GDALDatasetCopyWholeRaster's coverage logic (the H9 site) through a
    // different entry than the PoC, and lets us add an oracle before the
    // anchored CreateCopy that would re-find the known crash.
    try
    {
        GDALDataset* poSrcDS = reinterpret_cast<GDALDataset*>(hSrcDS);
        const int nBands = poSrcDS->GetRasterCount();
        const int nXSize = poSrcDS->GetRasterXSize();
        const int nYSize = poSrcDS->GetRasterYSize();

        if( nBands > 0 && nXSize > 0 && nYSize > 0 &&
            // keep per-input work tiny
            static_cast<int64_t>(nXSize) * nYSize < 64LL * 1024 * 1024 )
        {
            GDALRasterBand* poBand = poSrcDS->GetRasterBand(1);
            if( poBand != NULL )
            {
                int nBlockXSize = 0, nBlockYSize = 0;
                poBand->GetBlockSize(&nBlockXSize, &nBlockYSize);

                // Probe the whole raster coverage status. This walks every
                // block id (nBlocksPerRow * nBlocks) and passes each to
                // IsBlockAvailable -- the exact unchecked indexing H9 targets,
                // reached here WITHOUT the CreateCopy write path.
                double dfPct = -2.0;
                const int nStatus = poBand->GetDataCoverageStatus(
                    0, 0, nXSize, nYSize,
                    0 /* nMaskFlagStop: full scan */, &dfPct );

                // Oracle: GetDataCoverageStatus must report a coherent state.
                // For any correct implementation, a full-raster scan that
                // reports DATA or EMPTY must yield a percentage in [0,100];
                // -1 is only allowed when a mask-stop short-circuits (we pass
                // nMaskFlagStop==0, so it may not). A value outside this range
                // signals the coverage accounting consumed a block id whose
                // strip entry was out of the real array bounds (the root
                // cause: tag count > allocated strip array length).
                if( nStatus != 0 )
                {
                    if( !(dfPct >= 0.0 && dfPct <= 100.0) )
                    {
                        fprintf(stderr,
                            "[oracle:coverage_pct] full-scan dfPct=%g out of "
                            "[0,100] nStatus=%d XY=%dx%d block=%dx%d\n",
                            dfPct, nStatus, nXSize, nYSize,
                            nBlockXSize, nBlockYSize);
                        std::abort();
                    }
                }

                // Also probe a few per-block windows so odd-sized rasters hit
                // the trailing (partial) block ids that most often exceed the
                // deferred strile fill length.
                if( nBlockXSize > 0 && nBlockYSize > 0 )
                {
                    for( int iy = 0; iy < nYSize; iy += nBlockYSize )
                    {
                        for( int ix = 0; ix < nXSize; ix += nBlockXSize )
                        {
                            const int w = (ix + nBlockXSize <= nXSize)
                                ? nBlockXSize : (nXSize - ix);
                            const int h = (iy + nBlockYSize <= nYSize)
                                ? nBlockYSize : (nYSize - iy);
                            if( w <= 0 || h <= 0 ) continue;
                            double dfP = 0.0;
                            (void)poBand->GetDataCoverageStatus(
                                ix, iy, w, h, 0, &dfP);
                        }
                    }
                }
            }
        }
    }
    catch(...)
    {
        CPLPopErrorHandler();
        GDALClose(hSrcDS);
        VSIUnlink(pszTar);
        return 0;
    }

    // --- Anchored route: GDALCreateCopy into GTiff, forcing the
    // GDALDatasetCopyWholeRaster path with coverage/empty-block checking.
    // This is the H9 site reached via GTiffDataset::CreateCopy ->
    // GDALDatasetCopyWholeRaster (same crash route as the PoC but entered
    // directly through GDALCreateCopy, not via GDALTranslate's option parse). ---
    try
    {
        GDALDriverH hDrv = GDALGetDriverByName("GTiff");
        if( hDrv != NULL )
        {
            char** papszOpts = NULL;

            // TILED yes/no from knob0's low bit -> strip vs tile write path.
            papszOpts = CSLAddNameValue(papszOpts, "TILED",
                                        (knob0 & 1) ? "YES" : "NO");

            // Small tile/strip geometry so trailing partial blocks appear.
            if( knob0 & 1 )
            {
                papszOpts = CSLAddNameValue(papszOpts, "BLOCKXSIZE", "16");
                papszOpts = CSLAddNameValue(papszOpts, "BLOCKYSIZE", "16");
            }
            else
            {
                papszOpts = CSLAddNameValue(papszOpts, "BLOCKYSIZE",
                                            (knob1 & 1) ? "1" : "8");
            }

            // SPARSE_OK forces the empty-block optimisation (IsBlockAvailable
            // per block) during the copy.
            papszOpts = CSLAddNameValue(papszOpts, "SPARSE_OK",
                                        (knob1 & 2) ? "TRUE" : "FALSE");

            // Compression choice toggles the WriteEncodedStrip/Tile empty-block
            // decision as well (knob2).
            papszOpts = CSLAddNameValue(papszOpts, "COMPRESS",
                                        (knob2 & 1) ? "DEFLATE" : "NONE");

            const char* pszDst = "/vsimem/h9_out.tif";

            GDALDatasetH hOut = GDALCreateCopy(
                hDrv, pszDst, hSrcDS,
                FALSE /* bStrict */, papszOpts,
                NULL, NULL );

            CSLDestroy(papszOpts);

            if( hOut != NULL )
                GDALClose(hOut);

            VSIUnlink(pszDst);
        }
    }
    catch(...)
    {
        // library threw; treat as uninteresting, clean up below.
    }

    CPLPopErrorHandler();

    try
    {
        GDALClose(hSrcDS);
    }
    catch(...) {}

    VSIUnlink(pszTar);
    return 0;
}