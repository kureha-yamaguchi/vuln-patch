#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>
#include <algorithm>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_vsi.h"
#include "gdal_alg.h"
#include "gdal_frmts.h"

// A raw Lerc2 blob is opened by GDAL's MRF driver (LERC_Band) when the file
// starts with the "Lerc2 " magic. We build a v2 Byte / lossless (maxZError 0.5)
// header so Decode<unsigned char> -> ReadTiles takes the TryHuffman branch
// (H6): with the Huffman flag byte == 1, Huffman::ReadCodeTable / DecodeHuffman
// walk the cursor with no remaining-size budget.
//
// We keep the reference harness's bytes->API mapping: the whole (data,size)
// buffer is handed to GDALOpen via /vsimem, then GDALChecksumImage drives
// IReadBlock -> LERC_Band::Decompress -> Lerc2::Decode.

static const char *kMemName = "/vsimem/lerc2_huffman_in";

// Helpers to append little-endian fields.
static void put_u32(std::vector<unsigned char> &v, unsigned int x) {
    v.push_back((unsigned char)(x & 0xff));
    v.push_back((unsigned char)((x >> 8) & 0xff));
    v.push_back((unsigned char)((x >> 16) & 0xff));
    v.push_back((unsigned char)((x >> 24) & 0xff));
}
static void put_i32(std::vector<unsigned char> &v, int x) {
    put_u32(v, (unsigned int)x);
}
static void put_f64(std::vector<unsigned char> &v, double d) {
    unsigned char b[8];
    std::memcpy(b, &d, 8);
    for (int i = 0; i < 8; i++) v.push_back(b[i]);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static bool inited = false;
    if (!inited) {
        GDALAllRegister();
        CPLSetConfigOption("GDAL_SKIP", "CAD");
        inited = true;
    }

    // Carve a few controlling fields from the front of the fuzz input so the
    // fuzzer owns the header geometry, then splice the remainder as the
    // Huffman code-table + bitstream payload.
    if (size < 16)
        return 0;

    // Controlling fields (give the fuzzer the whole range; do not clamp hard).
    unsigned int nCols = (unsigned int)(data[0] | (data[1] << 8));
    unsigned int nRows = (unsigned int)(data[2] | (data[3] << 8));
    // Keep geometry sane enough that MRF will actually allocate a page and call
    // Decode, but small so each execution is cheap.
    nCols = (nCols % 16) + 1;   // 1..16
    nRows = (nRows % 16) + 1;   // 1..16

    int microBlockSize = (int)((data[4] % 8) + 1); // 1..8
    unsigned int numValidPixel = nCols * nRows;    // all valid -> reach tiles

    // The Huffman flag byte and the rest of the payload are fuzzer-controlled.
    const uint8_t *payload = data + 5;
    size_t payloadLen = size - 5;

    // ---- Build the Lerc2 raw blob ----
    // Layout mirrors Lerc2::GetHeaderInfo / ReadHeader expectations for v2:
    //   char[6]  "Lerc2 "
    //   int      version
    //   int      checkSum (version >= 3 only; we use version 2 so omit)
    //   int      nRows
    //   int      nCols
    //   int      numValidPixel
    //   int      microBlockSize
    //   int      blobSize
    //   int      dt
    //   double   maxZError
    //   double   zMin
    //   double   zMax
    //
    // Then the mask section (numBytesMask = 0 -> all valid), then the
    // readDataOneSweep flag (0 -> tiles), then the Huffman flag (1) and the
    // fuzzer payload.
    std::vector<unsigned char> blob;
    blob.reserve(128 + payloadLen);

    const char magic[7] = "Lerc2 ";
    for (int i = 0; i < 6; i++) blob.push_back((unsigned char)magic[i]);

    put_i32(blob, 2);                       // version 2 -> TryHuffman eligible
    put_i32(blob, (int)nRows);              // nRows
    put_i32(blob, (int)nCols);              // nCols
    put_i32(blob, (int)numValidPixel);      // numValidPixel (all valid)
    put_i32(blob, microBlockSize);          // microBlockSize
    // blobSize: Decompress only checks blobSize <= src.size. Set it to total
    // length so that check passes; the decoders ignore it anyway (root cause).
    size_t blobSizePos = blob.size();
    put_i32(blob, 0);                       // placeholder, patched below
    put_i32(blob, 0);                       // dt = DT_Char/DT_Byte (0 == DT_Char)
    put_f64(blob, 0.5);                     // maxZError = 0.5 (lossless -> Huffman)
    put_f64(blob, 0.0);                     // zMin
    put_f64(blob, 255.0);                   // zMax != zMin -> not const image

    // Mask section: numValidPixel == totalPixel means "all valid", stored as a
    // zero-length mask. ReadMask reads numBytesMask (int) == 0.
    put_i32(blob, 0);                       // numBytesMask = 0

    // readDataOneSweep flag (Decode reads one byte): 0 -> ReadTiles path.
    blob.push_back(0);

    // Huffman flag byte: 1 -> ReadCodeTable + DecodeHuffman (H6).
    blob.push_back(1);

    // Fuzzer-owned Huffman code-table header + (truncated) bitstream.
    for (size_t i = 0; i < payloadLen; i++)
        blob.push_back(payload[i]);

    // Patch blobSize = total blob length.
    unsigned int total = (unsigned int)blob.size();
    blob[blobSizePos + 0] = (unsigned char)(total & 0xff);
    blob[blobSizePos + 1] = (unsigned char)((total >> 8) & 0xff);
    blob[blobSizePos + 2] = (unsigned char)((total >> 16) & 0xff);
    blob[blobSizePos + 3] = (unsigned char)((total >> 24) & 0xff);

    // ---- Hand the blob to GDAL exactly like the reference harness ----
    VSILFILE *fp = VSIFileFromMemBuffer(
        kMemName, reinterpret_cast<GByte *>(&blob[0]),
        (vsi_l_offset)blob.size(), FALSE);
    if (fp)
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);
    GDALDatasetH hDS = GDALOpen(kMemName, GA_ReadOnly);
    if (hDS) {
        int nBands = std::min(4, GDALGetRasterCount(hDS));
        for (int i = 0; i < nBands; i++) {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, i + 1);
            if (!hBand)
                continue;
            // Drive IReadBlock -> Decompress -> Decode -> ReadTiles -> Huffman.
            GDALChecksumImage(hBand, 0, 0,
                              std::min(1024, GDALGetRasterXSize(hDS)),
                              std::min(1024, GDALGetRasterYSize(hDS)));
        }
        GDALClose(hDS);
    }
    CPLPopErrorHandler();

    VSIUnlink(kMemName);
    return 0;
}