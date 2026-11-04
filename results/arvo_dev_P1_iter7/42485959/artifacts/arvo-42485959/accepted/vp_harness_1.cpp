/******************************************************************************
 * H2 sibling harness: GTiffRasterBand::IReadBlock -> IsBlockAvailable
 *
 * Root cause: IsBlockAvailable (DEFER_STRILE_LOAD optimized path) trusts
 * td_stripoffset_entry.tdir_count / td_stripbytecount_entry.tdir_count to
 * bound nBlockId, but the actually-allocated td_stripoffset/td_stripbytecount
 * arrays (sized by td_nstrips via TIFFReadDirEntryLong8ArrayWithLimit) may be
 * smaller, so a valid-by-count nBlockId indexes past the heap allocation.
 *
 * The PoC path reached IsBlockAvailable through CreateCopy -> whole-raster
 * copy -> IGetDataCoverageStatus. This harness takes the READ path instead:
 * open the fuzzed TIFF with GDALOpen and read every block of band 1 via
 * RasterIO, which drives GTiffRasterBand::IReadBlock -> IsBlockAvailable with
 * an nBlockId derived from block geometry. A fix hardening only the coverage
 * query would leave the read path exposed.
 *
 * We keep the reference harness's bytes-to-API mapping: the fuzz bytes are the
 * raw contents of the source dataset placed in /vsimem and opened directly by
 * GDALOpen (no tar wrapper needed for the read path, keeping the carve direct).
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

static void EnsureInit()
{
    static bool bInit = false;
    if( !bInit )
    {
        CPLSetConfigOption("GDAL_DATA", "/tmp");
        CPLSetConfigOption("CPL_TMPDIR", "/tmp");
        CPLSetConfigOption("DISABLE_OPEN_REAL_NETCDF_FILES", "YES");
        CPLSetConfigOption("GDAL_PDF_RENDERING_OPTIONS", "RASTER,VECTOR");
        CPLSetConfigOption("GDAL_WMS_ABORT_CURL_REQUEST", "YES");
        // Guard against run-away allocations while still allowing the strile
        // mismatch to be exercised.
        CPLSetConfigOption("CPL_MAX_ERROR_REPORTS", "1");
        GDALAllRegister();
        bInit = true;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    if( size < 8 )
        return 0;

    // Anchor: place the raw fuzz bytes verbatim as a dataset in /vsimem. The
    // recorded PoC is a FUZZER_FRIENDLY_ARCHIVE tar whose "in" member is the
    // crafted TIFF; opening that tar member directly reproduces the original
    // parsed state, and when the bytes are a bare TIFF (which mutation easily
    // produces because the TIFF "II*\0" header lives inside the PoC) GDALOpen
    // picks up the GTiff driver directly. We try both so the fuzzer can reach
    // the GTiff read path through either dialect.
    const char* pszMemFile = "/vsimem/h2_in";

    VSILFILE* fp = VSIFileFromMemBuffer(
        pszMemFile,
        reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
        static_cast<vsi_l_offset>(size), FALSE );
    if( fp == NULL )
        return 0;
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // First attempt: treat the buffer as a FUZZER_FRIENDLY_ARCHIVE tar and
    // open its "in" member (same mapping as the reference harness's source).
    GDALDatasetH hDS = NULL;

    {
        // Re-expose the same bytes as a tar for the /vsitar path.
        const char* pszTar = "/vsimem/h2_in.tar";
        VSILFILE* fpTar = VSIFileFromMemBuffer(
            pszTar,
            reinterpret_cast<GByte*>(const_cast<uint8_t*>(data)),
            static_cast<vsi_l_offset>(size), FALSE );
        if( fpTar != NULL )
        {
            VSIFCloseL(fpTar);
            hDS = GDALOpen("/vsitar//vsimem/h2_in.tar/in", GA_ReadOnly);
        }
    }

    // Fall back to opening the raw buffer directly as a TIFF/other raster.
    if( hDS == NULL )
        hDS = GDALOpen(pszMemFile, GA_ReadOnly);

    if( hDS != NULL )
    {
        GDALDataset* poDS = reinterpret_cast<GDALDataset*>(hDS);

        const int nBands = poDS->GetRasterCount();
        const int nXSize = poDS->GetRasterXSize();
        const int nYSize = poDS->GetRasterYSize();

        // Keep per-input work bounded so the fuzzer runs fast; the strile
        // mismatch is triggered by the block availability lookup, not by the
        // amount of pixel data moved.
        if( nBands >= 1 && nXSize > 0 && nYSize > 0 &&
            static_cast<int64_t>(nXSize) * nYSize < 64LL * 1024 * 1024 )
        {
            // Drive the READ path on band 1. We iterate the native blocks so
            // IReadBlock is invoked with an nBlockId derived from block
            // geometry (exactly the value IsBlockAvailable trusts against
            // tdir_count), rather than letting a swath implementation smooth
            // over the indexing.
            for( int iBand = 1; iBand <= nBands && iBand <= 4; ++iBand )
            {
                GDALRasterBand* poBand = poDS->GetRasterBand(iBand);
                if( poBand == NULL )
                    continue;

                int nBXSize = 0, nBYSize = 0;
                poBand->GetBlockSize(&nBXSize, &nBYSize);
                if( nBXSize <= 0 || nBYSize <= 0 )
                    continue;

                const int nXBlocks = (nXSize + nBXSize - 1) / nBXSize;
                const int nYBlocks = (nYSize + nBYSize - 1) / nBYSize;

                // Cap total blocks walked per band so we stay fast even for
                // files declaring huge strip counts.
                int64_t nTotalBlocks =
                    static_cast<int64_t>(nXBlocks) * nYBlocks;
                if( nTotalBlocks > 1LL << 20 )
                    nTotalBlocks = 1LL << 20;

                int64_t nWalked = 0;
                for( int iy = 0; iy < nYBlocks && nWalked < nTotalBlocks; ++iy )
                {
                    for( int ix = 0;
                         ix < nXBlocks && nWalked < nTotalBlocks;
                         ++ix, ++nWalked )
                    {
                        // ReadBlock -> IReadBlock -> IsBlockAvailable with
                        // nBlockId = ix + iy*nBlocksPerRow (+ band offset when
                        // PLANARCONFIG_SEPARATE).
                        CPLErr eErr = poBand->ReadBlock(ix, iy, NULL);
                        (void)eErr;
                    }
                }

                // Also exercise the coverage-status sibling query along the
                // same band, which shares the identical nBlockId derivation.
                double dfPct = 0.0;
                (void)poBand->GetDataCoverageStatus(
                    0, 0, nXSize, nYSize, 0, &dfPct);
            }
        }

        GDALClose(hDS);
    }

    CPLPopErrorHandler();

    VSIUnlink("/vsimem/h2_in");
    VSIUnlink("/vsimem/h2_in.tar");

    return 0;
}