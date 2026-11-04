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

// H4 route: open a JPEG-compressed GTiff (with overviews when the fuzzer
// produces them) and drive a read on an overview band -> GTiffJPEGOverviewBand::IReadBlock
// -> GTiffDataset::IsBlockAvailable. This takes the READ path through the
// overview band, a distinct caller of IsBlockAvailable from the PoC's
// CreateCopy/IGetDataCoverageStatus route.
//
// The fuzz bytes are mapped to the API exactly as the reference harness does:
// the whole buffer becomes the in-memory TAR file, and the "in" member inside
// it is opened by GDAL. This keeps the recorded PoC a valid seed. We then
// diverge by reading overview-band blocks and querying data-coverage status
// directly on the source bands (without a CreateCopy that would copy the whole
// raster and accumulate allocations).

static void EnsureInit()
{
    static bool bInit = false;
    if (!bInit)
    {
        CPLSetConfigOption("CPL_TMPDIR", "/tmp");
        CPLSetConfigOption("GDAL_WMS_ABORT_CURL_REQUEST", "YES");
        // Keep memory bounded: do not allow huge cached blocks.
        CPLSetConfigOption("GDAL_CACHEMAX", "16");
        GDALAllRegister();
        bInit = true;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    if (size < 16)
        return 0;

    // Same bytes-to-API mapping as the reference harness: whole buffer is the
    // in-memory TAR archive (FUZZER_FRIENDLY_ARCHIVE), with member "in".
    VSILFILE *fp = VSIFileFromMemBuffer(
        "/vsimem/test.tar",
        reinterpret_cast<GByte *>(const_cast<uint8_t *>(data)),
        static_cast<vsi_l_offset>(size), FALSE);
    if (fp != nullptr)
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hDS = GDALOpen("/vsitar//vsimem/test.tar/in", GA_ReadOnly);
    if (hDS == nullptr)
    {
        CPLPopErrorHandler();
        VSIUnlink("/vsimem/test.tar");
        return 0;
    }

    GDALDataset *poDS = reinterpret_cast<GDALDataset *>(hDS);

    const int nBands = poDS->GetRasterCount();
    if (nBands >= 1)
    {
        // Cap work to keep per-input cost (and memory) small and bounded.
        const int nMaxBands = nBands < 4 ? nBands : 4;

        for (int iBand = 1; iBand <= nMaxBands; ++iBand)
        {
            GDALRasterBand *poBand = poDS->GetRasterBand(iBand);
            if (poBand == nullptr)
                continue;

            // --- NEW ROUTE: overview band read path ---
            // GTiffJPEGOverviewBand::IReadBlock (for JPEG-compressed GTiff with
            // internal overviews) calls IsBlockAvailable with an nBlockId
            // derived from block geometry. Reach it through the overview bands.
            const int nOverviews = poBand->GetOverviewCount();
            const int nMaxOvr = nOverviews < 4 ? nOverviews : 4;
            for (int iOvr = 0; iOvr < nMaxOvr; ++iOvr)
            {
                GDALRasterBand *poOvr = poBand->GetOverview(iOvr);
                if (poOvr == nullptr)
                    continue;

                int nBXSize = 0, nBYSize = 0;
                poOvr->GetBlockSize(&nBXSize, &nBYSize);
                if (nBXSize <= 0 || nBYSize <= 0)
                    continue;

                const int nXBlocks =
                    (poOvr->GetXSize() + nBXSize - 1) / nBXSize;
                const int nYBlocks =
                    (poOvr->GetYSize() + nBYSize - 1) / nBYSize;
                if (nXBlocks <= 0 || nYBlocks <= 0)
                    continue;

                // Bound total block reads to a small budget to avoid OOM.
                int nBudget = 32;
                for (int by = 0; by < nYBlocks && nBudget > 0; ++by)
                {
                    for (int bx = 0; bx < nXBlocks && nBudget > 0; ++bx)
                    {
                        --nBudget;
                        // Use GetLockedBlockRef/DropLock so blocks are reused
                        // from the cache rather than allocating fresh buffers.
                        GDALRasterBlock *poBlock =
                            poOvr->GetLockedBlockRef(bx, by, FALSE);
                        if (poBlock != nullptr)
                            poBlock->DropLock();
                    }
                }

                // Also exercise the coverage-status query on the overview band:
                // IGetDataCoverageStatus -> IsBlockAvailable, a different caller
                // than the read path above, same underlying count assumption.
                double dfPct = 0.0;
                poOvr->GetDataCoverageStatus(
                    0, 0,
                    poOvr->GetXSize() > 0 ? poOvr->GetXSize() : 1,
                    poOvr->GetYSize() > 0 ? poOvr->GetYSize() : 1,
                    0, &dfPct);
            }

            // --- Also drive the base-band read path (IReadBlock ->
            // IsBlockAvailable) with a tight budget, so this harness still
            // explores the main-directory strile arrays. ---
            int nBXSize = 0, nBYSize = 0;
            poBand->GetBlockSize(&nBXSize, &nBYSize);
            if (nBXSize > 0 && nBYSize > 0)
            {
                const int nXBlocks =
                    (poBand->GetXSize() + nBXSize - 1) / nBXSize;
                const int nYBlocks =
                    (poBand->GetYSize() + nBYSize - 1) / nBYSize;
                int nBudget = 32;
                for (int by = 0; by < nYBlocks && nBudget > 0; ++by)
                {
                    for (int bx = 0; bx < nXBlocks && nBudget > 0; ++bx)
                    {
                        --nBudget;
                        GDALRasterBlock *poBlock =
                            poBand->GetLockedBlockRef(bx, by, FALSE);
                        if (poBlock != nullptr)
                            poBlock->DropLock();
                    }
                }
            }
        }
    }

    GDALClose(hDS);
    CPLPopErrorHandler();
    VSIUnlink("/vsimem/test.tar");

    return 0;
}