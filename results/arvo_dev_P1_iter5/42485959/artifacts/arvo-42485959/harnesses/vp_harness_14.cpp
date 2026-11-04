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

// H6: drive the input into GTiffRasterBand::IGetDataCoverageStatus directly
// through the public GDALGetDataCoverageStatus() API, rather than through the
// CreateCopy/GDALTranslate coverage-scan path the recorded PoC used. Same root
// cause: IsBlockAvailable trusts td_stripoffset_entry.tdir_count to be <= the
// actual (possibly truncated) strile array allocation, and IGetDataCoverageStatus
// walks every block in the requested window, feeding block ids up to the number
// of blocks into IsBlockAvailable. By driving the coverage window ourselves and
// letting the fuzzer own the window bounds and the on-disk tag counts, we reach
// the same indexing from a different public entry point.

static void EnsureInit()
{
    static bool bInit = false;
    if( !bInit )
    {
        CPLSetConfigOption("GDAL_DATA", "/tmp");
        CPLSetConfigOption("CPL_TMPDIR", "/tmp");
        CPLSetConfigOption("GDAL_WMS_ABORT_CURL_REQUEST", "YES");
        GDALAllRegister();
        bInit = true;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    if( size < 16 )
        return 0;

    // Keep the PoC's bytes-to-API mapping for the main input: the recorded PoC
    // is a FUZZER_FRIENDLY_ARCHIVE containing a member "in" which is the TIFF.
    // We hand the whole (data,size) buffer to the archive vsi layer verbatim,
    // exactly like the reference harness, so the seed still parses.
    const char* pszArchive = "/vsimem/h6.tar";
    VSILFILE* fp = VSIFileFromMemBuffer(
        pszArchive,
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        static_cast<vsi_l_offset>(size), FALSE );
    if( fp == NULL )
        return 0;
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Open the TIFF member of the archive read-only (GA_ReadOnly keeps us on
    // the DEFER_STRILE_LOAD branch inside IsBlockAvailable).
    GDALDatasetH hDS = GDALOpen( "/vsitar//vsimem/h6.tar/in", GA_ReadOnly );
    if( hDS == NULL )
    {
        CPLPopErrorHandler();
        VSIUnlink(pszArchive);
        return 0;
    }

    const int nBands = GDALGetRasterCount(hDS);
    const int nXSize = GDALGetRasterXSize(hDS);
    const int nYSize = GDALGetRasterYSize(hDS);

    if( nBands >= 1 && nXSize > 0 && nYSize > 0 )
    {
        // Carve the coverage window from the first fuzz bytes so libFuzzer owns
        // the extent; do NOT clamp to the raster size — the whole point is to
        // let the window span (or exceed) the declared raster, producing block
        // ids that walk the full tdir_count range inside IGetDataCoverageStatus.
        // We do keep the window valid enough that GDAL doesn't reject it before
        // reaching the band code.
        uint32_t w0 = static_cast<uint32_t>(data[0]) |
                      (static_cast<uint32_t>(data[1]) << 8) |
                      (static_cast<uint32_t>(data[2]) << 16) |
                      (static_cast<uint32_t>(data[3]) << 24);
        uint32_t w1 = static_cast<uint32_t>(data[4]) |
                      (static_cast<uint32_t>(data[5]) << 8) |
                      (static_cast<uint32_t>(data[6]) << 16) |
                      (static_cast<uint32_t>(data[7]) << 24);

        // Choose which band to query (also fuzz-controlled).
        int nBand = 1 + (static_cast<int>(data[8]) % nBands);

        // The most direct route: query the whole raster. This makes
        // IGetDataCoverageStatus iterate across all blocks, driving block ids
        // right up to the number of blocks — the exact indices that index past
        // the (possibly truncated) strile arrays.
        int nXOff = 0;
        int nYOff = 0;
        int nWinX = nXSize;
        int nWinY = nYSize;

        // Variant window: let a fraction of inputs probe sub-windows and
        // windows biased toward the far edge of the raster, varying the first
        // and last block ids visited.
        if( (data[9] & 1) != 0 )
        {
            nXOff = static_cast<int>(w0 % static_cast<uint32_t>(nXSize));
            nYOff = static_cast<int>(w1 % static_cast<uint32_t>(nYSize));
            nWinX = nXSize - nXOff;
            nWinY = nYSize - nYOff;
            if( nWinX < 1 ) nWinX = 1;
            if( nWinY < 1 ) nWinY = 1;
        }

        GDALRasterBandH hBand = GDALGetRasterBand(hDS, nBand);
        if( hBand != NULL )
        {
            double dfDataPct = 0.0;

            // Primary call: full/biased window coverage status. This is the
            // anchored route into IGetDataCoverageStatus -> IsBlockAvailable.
            int nStatus = GDALGetDataCoverageStatus(
                hBand, nXOff, nYOff, nWinX, nWinY, 0, &dfDataPct );
            (void)nStatus;

            // Explore: re-enter the same site with a mask-stop variant so the
            // early-return branch of IGetDataCoverageStatus is also exercised,
            // and with a one-block-at-a-time sweep that stresses the last
            // block id (closest to tdir_count) in isolation.
            double dfPct2 = 0.0;
            (void)GDALGetDataCoverageStatus(
                hBand, nXOff, nYOff, nWinX, nWinY,
                GDAL_DATA_COVERAGE_STATUS_DATA, &dfPct2 );

            int nBXSize = 0, nBYSize = 0;
            GDALGetBlockSize(hBand, &nBXSize, &nBYSize);
            if( nBXSize > 0 && nBYSize > 0 )
            {
                // Probe the extreme corner block, derived from raster geometry,
                // which produces the largest block id -> the index most likely
                // to exceed a truncated strile array.
                int nCornerX = nXSize - 1;
                int nCornerY = nYSize - 1;
                if( nCornerX < 0 ) nCornerX = 0;
                if( nCornerY < 0 ) nCornerY = 0;
                double dfPct3 = 0.0;
                (void)GDALGetDataCoverageStatus(
                    hBand, nCornerX, nCornerY, 1, 1, 0, &dfPct3 );
            }
        }
    }

    GDALClose(hDS);
    CPLPopErrorHandler();
    VSIUnlink(pszArchive);

    return 0;
}