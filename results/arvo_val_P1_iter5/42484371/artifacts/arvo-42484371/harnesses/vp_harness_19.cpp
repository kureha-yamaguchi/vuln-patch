#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>
#include <algorithm>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_vsi.h"
#include "gdal_alg.h"
#include "gdal_frmts.h"

// Append helpers for building the raw Lerc2 blob.
static void put_i32(std::vector<uint8_t> &b, int32_t v) {
    uint8_t t[4];
    memcpy(t, &v, 4);
    b.insert(b.end(), t, t + 4);
}
static void put_u32(std::vector<uint8_t> &b, uint32_t v) {
    uint8_t t[4];
    memcpy(t, &v, 4);
    b.insert(b.end(), t, t + 4);
}
static void put_f64(std::vector<uint8_t> &b, double v) {
    uint8_t t[8];
    memcpy(t, &v, 8);
    b.insert(b.end(), t, t + 8);
}

static void ensure_init() {
    static bool inited = false;
    if (!inited) {
        CPLSetConfigOption("GDAL_SKIP", "CAD");
        GDALAllRegister();
        CPLPushErrorHandler(CPLQuietErrorHandler);
        inited = true;
    }
}

// Build a raw Lerc2 blob that steers Decode toward the ReadDataOneSweep branch
// (readDataOneSweep flag byte = 1). The fuzzer owns nRows/nCols/dt/numValidPixel
// and the truncated payload tail, so the one-sweep copy can over-read.
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    ensure_init();

    if (size < 16)
        return 0;

    // Carve controlling fields from the fuzz bytes (give the fuzzer full range).
    // Lerc2 version: 1 avoids the Huffman branch; keep it small/stable.
    int32_t version = 1;

    // nRows/nCols: small positive to keep page allocation bounded but let the
    // fuzzer influence tiling / per-pixel count. We derive them from input but
    // clamp to a sane upper bound only (not down to "safe" values of the count).
    uint32_t r0 = ((uint32_t)data[0] | ((uint32_t)data[1] << 8));
    uint32_t c0 = ((uint32_t)data[2] | ((uint32_t)data[3] << 8));
    int32_t nRows = (int32_t)(1 + (r0 % 64));
    int32_t nCols = (int32_t)(1 + (c0 % 64));

    // numValidPixel: fuzzer-controlled, intentionally may exceed what payload
    // carries. Keep > 0 so Decode proceeds to the one-sweep copy.
    int32_t total = nRows * nCols;
    uint32_t nvp0 = ((uint32_t)data[4] | ((uint32_t)data[5] << 8) |
                     ((uint32_t)data[6] << 16) | ((uint32_t)data[7] << 24));
    int32_t numValidPixel = (int32_t)(1 + (nvp0 % (uint32_t)(total > 0 ? total : 1)));

    // microBlockSize: fuzzer-controlled (affects tile count if tiled branch
    // ever taken), keep nonzero.
    int32_t microBlockSize = (int32_t)(1 + (data[8] % 32));

    // dt selects the template instantiation. Keep Byte here (sizeof 1) which is
    // the PoC's dialect; the fuzzer tail then under-feeds the one-sweep copy.
    // DataType enum in Lerc2: DT_Char=0, DT_Byte=1, ... We want DT_Byte.
    int32_t dt = 1; // DT_Byte

    // maxZError: 0 (lossless) but != 0.5 so Huffman branch (version>1) not hit.
    double maxZError = 0.0;

    // zMin != zMax so Decode does NOT take the const-image early return.
    double zMin = 0.0;
    double zMax = 255.0;

    // Build header. Lerc2 header layout (version 1):
    //   char[6] "Lerc2 " + nationals; GetHeaderInfo parses:
    //   magic string, version int, nRows, nCols, numValidPixel, microBlockSize,
    //   blobSize, dt, then maxZError/zMin/zMax doubles.
    std::vector<uint8_t> blob;
    const char magic[6] = {'L', 'e', 'r', 'c', '2', ' '};
    blob.insert(blob.end(), magic, magic + 6);

    put_i32(blob, version);

    // Placeholder for blobSize written later; record its offset.
    put_i32(blob, nRows);
    put_i32(blob, nCols);
    put_i32(blob, numValidPixel);
    put_i32(blob, microBlockSize);

    size_t blobSizeOffset = blob.size();
    put_i32(blob, 0); // blobSize, patched below

    put_i32(blob, dt);
    put_f64(blob, maxZError);
    put_f64(blob, zMin);
    put_f64(blob, zMax);

    // Mask section: numBytesMask = 0 (all-valid mask stored implicitly).
    put_i32(blob, 0);

    // readDataOneSweep flag byte = 1 -> ReadDataOneSweep path.
    blob.push_back(1);

    // Payload tail: splice the remaining fuzz bytes directly. Deliberately
    // truncated / under-length relative to numValidPixel*sizeof(T) so the
    // unbounded one-sweep copy over-reads. Fuzzer mutations vary this length.
    size_t tailStart = 9;
    if (tailStart < size) {
        blob.insert(blob.end(), data + tailStart, data + size);
    }

    // Patch blobSize = full blob length (only checked <= src.size downstream).
    {
        int32_t bs = (int32_t)blob.size();
        memcpy(&blob[blobSizeOffset], &bs, 4);
    }

    // Write blob to an in-memory file and open via the MRF driver's raw-LERC
    // open path.
    const char *fname = "/vsimem/lerc_onesweep.lrc";
    VSILFILE *fp = VSIFileFromMemBuffer(
        fname, reinterpret_cast<GByte *>(blob.data()),
        static_cast<vsi_l_offset>(blob.size()), FALSE);
    if (fp == nullptr)
        return 0;
    VSIFCloseL(fp);

    GDALDatasetH hDS = GDALOpen(fname, GA_ReadOnly);
    if (hDS != nullptr) {
        int nBands = std::min(4, GDALGetRasterCount(hDS));
        for (int i = 0; i < nBands; i++) {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, i + 1);
            if (hBand == nullptr)
                continue;

            // Route A: drive the one-sweep decode through GetHistogram, a
            // public entry not exercised by prior harnesses. It calls
            // GetLockedBlockRef -> IReadBlock -> LERC_Band::Decompress ->
            // Lerc2::Decode -> ReadDataOneSweep before any checksum path.
            double dfMin = 0.0, dfMax = 256.0;
            const int nBuckets = 256;
            std::vector<GUIntBig> hist(nBuckets, 0);
            GDALGetRasterHistogramEx(hBand, dfMin, dfMax, nBuckets,
                                     hist.data(), FALSE, TRUE, nullptr, nullptr);

            // Route B: also exercise the checksum path (anchor), reaching the
            // same decode region a second way.
            GDALChecksumImage(hBand, 0, 0,
                              std::min(64, GDALGetRasterXSize(hDS)),
                              std::min(64, GDALGetRasterYSize(hDS)));
        }
        GDALClose(hDS);
    }

    VSIUnlink(fname);
    return 0;
}