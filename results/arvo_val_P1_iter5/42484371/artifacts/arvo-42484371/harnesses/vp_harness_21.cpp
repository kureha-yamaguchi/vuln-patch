#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include <unistd.h>
#include <algorithm>
#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_vsi.h"
#include "gdal_alg.h"
#include "gdal_frmts.h"

// Minimal re-declaration not needed; we use only public C API declared above.

#define MEM_FILENAME "/vsimem/lerc_h3"

static void EnsureInit()
{
    static bool done = false;
    if (!done)
    {
        GDALAllRegister();
        CPLSetConfigOption("GDAL_SKIP", "CAD");
        done = true;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    // The recorded PoC is a raw Lerc2 blob that GDAL can open as an MRF/LERC
    // tile via the raw-LERC open path. We pass (data,size) through verbatim,
    // exactly like the reference harness does (VSIFileFromMemBuffer +
    // GDALOpen), so the seeded PoC remains a valid seed and the fuzzer's
    // mutations drive the Lerc2 header fields (dt / comprFlag / microBlockSize)
    // that select the ReadVariableDataType branch (comprFlag&3 == 3 with a
    // wide dt). We do NOT re-encode or clamp those bytes.
    //
    // To bias the fuzzer toward the H3 dialect (constant-offset tile with wide
    // dt), when the input already begins with the Lerc2 magic we leave the
    // header fields owned by the fuzzer, but we make sure to exercise it: the
    // caller input governs nCols/nRows/microBlockSize/dt/comprFlag directly.

    if (size < 2)
        return 0;

    // Feed the raw bytes into the in-memory file; let GDALOpen sniff the
    // format. For the raw-LERC path the header "Lerc2 " magic triggers the MRF
    // LERC decoder. We do not prepend anything so the PoC stays intact.
    VSILFILE *fp = VSIFileFromMemBuffer(
        MEM_FILENAME,
        reinterpret_cast<GByte *>(const_cast<uint8_t *>(data)),
        static_cast<vsi_l_offset>(size), FALSE);
    if (fp == nullptr)
        return 0;
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hDS = GDALOpen(MEM_FILENAME, GA_ReadOnly);
    if (hDS != nullptr)
    {
        const int nBands = std::min(4, GDALGetRasterCount(hDS));
        for (int i = 0; i < nBands; i++)
        {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, i + 1);
            if (hBand == nullptr)
                continue;

            int nBlockXSize = 0, nBlockYSize = 0;
            GDALGetBlockSize(hBand, &nBlockXSize, &nBlockYSize);
            if (nBlockXSize <= 0 || nBlockYSize <= 0)
                continue;
            // Avoid pathological huge pages that would just OOM; keep the
            // harness fast. This does not clamp the Lerc2 header fields the
            // fuzzer controls, it only gates the decode attempt.
            if (nBlockYSize > 0 &&
                nBlockXSize > 10 * 1024 * 1024 / nBlockYSize)
                continue;

            // NEW ROUTE: GDALGetRandomRasterSample is a route-in listed as not
            // yet exercised by the set. It calls GetLockedBlockRef ->
            // IReadBlock -> LERC_Band::Decompress -> Lerc2::Decode ->
            // ReadTiles -> ReadTile -> ReadVariableDataType, the H3 site,
            // through a code path the checksum-only harnesses never take.
            const int nSamples = 256;
            float *pafSampleBuf =
                static_cast<float *>(VSIMalloc(sizeof(float) * nSamples));
            if (pafSampleBuf != nullptr)
            {
                GDALGetRandomRasterSample(hBand, nSamples, pafSampleBuf);
                VSIFree(pafSampleBuf);
            }

            // Also drive a direct per-line RasterIO read (reaches IReadBlock
            // -> Decompress -> ReadTile -> ReadVariableDataType via a second,
            // different block-cache path) so that on a fixed build the whole
            // region keeps getting explored even if the sample path short
            // circuits.
            const int nXSize = std::min(512, GDALGetRasterXSize(hDS));
            const int nYSize = std::min(512, GDALGetRasterYSize(hDS));
            if (nXSize > 0 && nYSize > 0)
            {
                const GDALDataType eDT = GDALGetRasterDataType(hBand);
                const int nDTSize = GDALGetDataTypeSizeBytes(eDT);
                if (nDTSize > 0)
                {
                    void *pLine = VSIMalloc(
                        static_cast<size_t>(nXSize) * nDTSize);
                    if (pLine != nullptr)
                    {
                        // Read one interior line; this forces decode of the
                        // tile containing the H3 constant-offset tile.
                        GDALRasterIO(hBand, GF_Read, 0, 0, nXSize, 1,
                                     pLine, nXSize, 1, eDT, 0, 0);
                        VSIFree(pLine);
                    }
                }
            }
        }

        GDALClose(hDS);
    }

    CPLPopErrorHandler();
    VSIUnlink(MEM_FILENAME);
    return 0;
}