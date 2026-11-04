#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <algorithm>
#include <vector>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_vsi.h"
#include "gdal_alg.h"
#include "gdal_frmts.h"

// Public dataset-level RasterIO entry point (declared in gdal.h).
// Not called by any accepted harness.
extern "C" CPLErr CPL_STDCALL GDALDatasetRasterIO(
    GDALDatasetH, GDALRWFlag, int, int, int, int, void*,
    int, int, GDALDataType, int, int*, int, int, int);

static void init_once()
{
    static bool done = false;
    if (done) return;
    done = true;
    CPLSetConfigOption("GDAL_SKIP", "CAD");
    GDALAllRegister();
    CPLPushErrorHandler(CPLQuietErrorHandler);
}

// Build a raw Lerc2 blob that steers H3: a tiled Lerc2 with a wide
// (Int/Double) data type whose last tile is a constant-offset tile
// (comprFlag&3 == 3), so the decoder calls ReadVariableDataType at the
// very end of a short blob. The fuzzer owns the header/tile bytes that
// matter; we only pin the magic + the branch-selecting structure.
static std::vector<uint8_t> build_h3_blob(const uint8_t *data, size_t size)
{
    std::vector<uint8_t> b;

    // Lerc2 magic string "Lerc2 " as the recorded PoC starts with.
    static const char kMagic[] = "Lerc2 ";
    b.insert(b.end(), kMagic, kMagic + 6);

    // Splice the entire fuzz payload after the magic. The Lerc2 header
    // parser (GetHeaderInfo) reads version, dt, nRows/nCols,
    // microBlockSize, numValidPixel, zMin/zMax, maxZError, blobSize from
    // these bytes. We deliberately do NOT clamp dt, microBlockSize or the
    // per-tile comprFlag: the fuzzer must be free to select dt = Int(4) /
    // Double(7) and comprFlag&3 == 3 so ReadVariableDataType reads a wide
    // offset past the end of a short tile buffer.
    //
    // To make the "constant-offset wide dtype at end of blob" shape
    // reachable early, nudge a few bytes toward a small wide-dtype image
    // if the fuzzer has not already chosen otherwise: but only when the
    // input is too small to encode a header itself, so mutations stay in
    // control.
    if (size < 8) {
        // Minimal scaffold so the header parser has something to chew on;
        // leave the dt / flag fields taken from whatever bytes exist.
        uint8_t scratch[64];
        memset(scratch, 0, sizeof(scratch));
        for (size_t i = 0; i < size && i < sizeof(scratch); i++)
            scratch[i] = data[i];
        // Force a wide data type (Int = 4) in a plausible header slot so
        // GetL2DataType picks Int32 and the wide-offset path is live.
        // The exact slot varies by version; we scatter the hint.
        scratch[6] = 4;      // dt-ish
        scratch[7] = scratch[7] ? scratch[7] : 2; // version-ish
        b.insert(b.end(), scratch, scratch + sizeof(scratch));
    } else {
        b.insert(b.end(), data, data + size);
    }

    return b;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    init_once();

    if (size == 0 || size > 1 << 20)
        return 0;

    // Compose the H3-steered container and hand it to GDAL as a raw
    // standalone LERC blob (the MRF driver recognizes raw .lrc/LERC data).
    std::vector<uint8_t> blob = build_h3_blob(data, size);

    const char *fname = "/vsimem/h3_lerc.lrc";
    VSILFILE *fp = VSIFileFromMemBuffer(
        fname, reinterpret_cast<GByte*>(blob.data()), blob.size(), FALSE);
    if (!fp) return 0;
    VSIFCloseL(fp);

    GDALDatasetH hDS = GDALOpen(fname, GA_ReadOnly);
    if (!hDS) {
        VSIUnlink(fname);
        return 0;
    }

    const int nBands = GDALGetRasterCount(hDS);
    const int nXS = GDALGetRasterXSize(hDS);
    const int nYS = GDALGetRasterYSize(hDS);

    if (nBands >= 1 && nXS > 0 && nYS > 0 &&
        nXS <= 4096 && nYS <= 4096 &&
        (int64_t)nXS * nYS <= 16 * 1024 * 1024)
    {
        GDALRasterBandH hBand = GDALGetRasterBand(hDS, 1);
        GDALDataType eDT = GDALGetRasterDataType(hBand);
        int nDTSize = GDALGetDataTypeSizeBytes(eDT);
        if (nDTSize > 0)
        {
            // ---- NEW ROUTE #1: dataset-level RasterIO (GDALDatasetRasterIO),
            // which no accepted harness calls. Request a downsized buffer so
            // IRasterIO takes a resampling branch distinct from the packed
            // full-width path GDALChecksumImage uses. This still funnels into
            // GetLockedBlockRef -> GDALMRFRasterBand::IReadBlock ->
            // LERC_Band::Decompress -> Lerc2::Decode -> ReadTiles ->
            // ReadTile -> ReadVariableDataType (H3).
            int outW = std::max(1, nXS / 2);
            int outH = std::max(1, nYS / 2);
            size_t cells = (size_t)outW * (size_t)outH;
            int bandList1[1] = { 1 };

            // read as native type into a downsampled buffer
            std::vector<uint8_t> bufA(cells * (size_t)nDTSize, 0);
            CPLErr eA = GDALDatasetRasterIO(
                hDS, GF_Read, 0, 0, nXS, nYS,
                bufA.data(), outW, outH, eDT,
                1, bandList1, 0, 0, 0);

            // ---- NEW ROUTE #2 / metamorphic: read the SAME window again at
            // native resolution through band-level GDALRasterIO. Two correct
            // reads of the same region through two public entry points must
            // produce block caches that do not disagree in a way that crashes;
            // and the top-left downsampled pixel must equal the native one.
            size_t fullCells = (size_t)nXS * (size_t)nYS;
            std::vector<uint8_t> bufB(fullCells * (size_t)nDTSize, 0);
            CPLErr eB = GDALRasterIO(
                hBand, GF_Read, 0, 0, nXS, nYS,
                bufB.data(), nXS, nYS, eDT, 0, 0);

            if (eA == CE_None && eB == CE_None)
            {
                // Metamorphic oracle: the native-resolution top-left pixel is
                // the source for the downsampled top-left pixel under nearest
                // resampling (the default). They must match byte-for-byte for
                // any correct decoder. A mismatch means the two read paths
                // decoded the SAME tile bytes differently -- a latent
                // correctness bug the sanitizer would not catch.
                if (cells >= 1 && fullCells >= 1 &&
                    (size_t)nDTSize <= bufA.size() &&
                    (size_t)nDTSize <= bufB.size())
                {
                    if (memcmp(bufA.data(), bufB.data(), (size_t)nDTSize) != 0)
                    {
                        fprintf(stderr,
                            "[oracle:lerc_read_path_disagree] "
                            "downsampled(0,0) != native(0,0) for same tile "
                            "(dt=%d size=%dx%d)\n", (int)eDT, nXS, nYS);
                        std::abort();
                    }
                }
            }

            // ---- NEW ROUTE #3: a second downsized dataset read of a shifted
            // window to exercise a different edge/last-tile selection, which
            // is exactly where the constant-offset wide tile sits in H3.
            if (nXS >= 2 && nYS >= 2)
            {
                int w2 = nXS - 1, h2 = nYS - 1;
                int ow2 = std::max(1, w2 / 2);
                int oh2 = std::max(1, h2 / 2);
                size_t c2 = (size_t)ow2 * (size_t)oh2;
                std::vector<uint8_t> bufC(c2 * (size_t)nDTSize, 0);
                GDALDatasetRasterIO(
                    hDS, GF_Read, 1, 1, w2, h2,
                    bufC.data(), ow2, oh2, eDT,
                    1, bandList1, 0, 0, 0);
            }
        }
    }

    GDALClose(hDS);
    VSIUnlink(fname);
    return 0;
}