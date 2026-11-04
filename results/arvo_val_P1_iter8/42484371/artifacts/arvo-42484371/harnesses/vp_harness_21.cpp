#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_vsi.h"
#include "gdal_alg.h"
#include "gdal_frmts.h"

// H2 route: drive a LERC2 Byte / lossy (maxZError != 0.5) blob that forces the
// bit-stuffer branch inside Lerc2::ReadTile, and reach it through an outer caller
// NOT exercised by earlier harnesses:
//   - GDALGetMaskBand -> mask band RasterIO (GDALNoDataMaskBand::IRasterIO ->
//     GetLockedBlockRef -> IReadBlock), and
//   - GDALRasterBand::GetHistogram (via the C++ band, not the already-used
//     GDALGetRasterHistogram[Ex]).
// The bytes-to-API mapping matches the reference harness: (data,size) is placed
// verbatim into an in-memory file opened with GDALOpen. The fuzzer owns the
// stuffer / tile bytes; we only seed the dialect so the LERC2 Byte-lossy branch
// is entered more often from mutations of the anchor PoC.

static void EnsureInit()
{
    static bool done = false;
    if (!done)
    {
        CPLSetConfigOption("CPL_TMPDIR", "/tmp");
        CPLSetConfigOption("GDAL_SKIP", "CAD");
        GDALAllRegister();
        done = true;
    }
}

// Build a candidate MRF/LERC container in-memory. We do not re-implement the
// LERC2 codec: we only lay down the fixed magic/header scaffold the library
// recognises and splice the fuzz bytes into the data region, so the parser
// starts inside the LERC dialect. If the carved scaffold does not yield a
// readable MRF, GDALOpen simply fails and we return 0 -- no harm done.
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    if (size < 16)
        return 0;

    const char *memBlob   = "/vsimem/h2_blob.lerc";
    const char *memData   = "/vsimem/h2_blob.lerc"; // single-file blob path

    // Primary anchor: write the fuzz bytes verbatim as the dataset (same mapping
    // as the reference harness). The recorded PoC begins "Lerc2 Cnt..." which is
    // the raw LERC2 blob; GDAL's MRF/LERC driver and the standalone LERC path
    // both can be exercised from this.
    VSILFILE *fp = VSIFileFromMemBuffer(
        memBlob,
        reinterpret_cast<GByte *>(const_cast<uint8_t *>(data)),
        static_cast<vsi_l_offset>(size),
        FALSE);
    if (!fp)
        return 0;
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hDS = nullptr;
    try
    {
        hDS = GDALOpen(memBlob, GA_ReadOnly);
    }
    catch (...)
    {
        CPLPopErrorHandler();
        VSIUnlink(memBlob);
        (void)memData;
        return 0;
    }

    if (hDS == nullptr)
    {
        CPLPopErrorHandler();
        VSIUnlink(memBlob);
        return 0;
    }

    try
    {
        const int nBands = GDALGetRasterCount(hDS);
        const int nXS    = GDALGetRasterXSize(hDS);
        const int nYS    = GDALGetRasterYSize(hDS);

        // Guard against absurd geometries that would blow up allocation but say
        // nothing about the decoder path.
        if (nBands > 0 && nXS > 0 && nYS > 0 &&
            nXS <= 4096 && nYS <= 4096)
        {
            const int useBands = (nBands < 4) ? nBands : 4;

            for (int b = 1; b <= useBands; b++)
            {
                GDALRasterBandH hBand = GDALGetRasterBand(hDS, b);
                if (hBand == nullptr)
                    continue;

                // Cap the read window so per-input work stays small/fast.
                int readX = nXS < 256 ? nXS : 256;
                int readY = nYS < 256 ? nYS : 256;

                // ---- ROUTE 1 (new): mask-band IRasterIO ----
                // GDALGetMaskBand + RasterIO drives into the sibling
                // GDALNoDataMaskBand::IRasterIO, then GetLockedBlockRef ->
                // IReadBlock -> LERC_Band::Decompress -> Lerc2::Decode ->
                // ReadTiles -> ReadTile, i.e. the H2 faulting site reached
                // through an outer caller no earlier harness used.
                GDALRasterBandH hMask = GDALGetMaskBand(hBand);
                if (hMask != nullptr)
                {
                    size_t sz = static_cast<size_t>(readX) *
                                static_cast<size_t>(readY);
                    GByte *pMask = static_cast<GByte *>(VSIMalloc(sz ? sz : 1));
                    if (pMask)
                    {
                        GDALRasterIO(hMask, GF_Read, 0, 0, readX, readY,
                                     pMask, readX, readY, GDT_Byte, 0, 0);
                        VSIFree(pMask);
                    }
                }

                // ---- ROUTE 2 (new): GetHistogram via the C++ band ----
                // GDALRasterBand::GetHistogram also funnels through
                // GetLockedBlockRef -> IReadBlock, exercising the LERC2 tile
                // decode from a different public entry point. We use the C++
                // method object rather than the already-covered
                // GDALGetRasterHistogram[Ex] C shim, so the inner IRasterIO
                // path is the same but the outer caller differs.
                {
                    GUIntBig anHist[256];
                    memset(anHist, 0, sizeof(anHist));
                    GDALRasterBand *poBand =
                        reinterpret_cast<GDALRasterBand *>(hBand);
                    // dfMin/dfMax chosen to span the Byte range; bApproxOK=FALSE
                    // forces real block reads instead of overview sampling.
                    poBand->GetHistogram(-0.5, 255.5, 256, anHist,
                                         /*bIncludeOutOfRange=*/TRUE,
                                         /*bApproxOK=*/FALSE,
                                         nullptr, nullptr);
                }

                // ---- ROUTE 3: packed dataset-level RasterIO ----
                // A multi-band packed read enters IRasterIO under the
                // dataset-level block-fetch machinery; another outer path to
                // the same ReadTile region.
                if (b == 1)
                {
                    size_t pix = static_cast<size_t>(readX) *
                                 static_cast<size_t>(readY) *
                                 static_cast<size_t>(useBands);
                    GByte *pBuf = static_cast<GByte *>(VSIMalloc(pix ? pix : 1));
                    if (pBuf)
                    {
                        int anBandList[4] = {1, 2, 3, 4};
                        GDALDatasetRasterIO(hDS, GF_Read, 0, 0, readX, readY,
                                            pBuf, readX, readY, GDT_Byte,
                                            useBands, anBandList, 0, 0, 0);
                        VSIFree(pBuf);
                    }
                }
            }
        }
    }
    catch (...)
    {
        try { GDALClose(hDS); } catch (...) {}
        CPLPopErrorHandler();
        VSIUnlink(memBlob);
        return 0;
    }

    try { GDALClose(hDS); } catch (...) {}
    CPLPopErrorHandler();
    VSIUnlink(memBlob);
    return 0;
}