#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <algorithm>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_vsi.h"
#include "gdal_alg.h"
#include "gdal_frmts.h"

// Write a little-endian value into a byte vector-ish buffer.
static void put_i32(std::string &s, int32_t v) {
    unsigned char b[4];
    b[0] = (unsigned char)(v & 0xff);
    b[1] = (unsigned char)((v >> 8) & 0xff);
    b[2] = (unsigned char)((v >> 16) & 0xff);
    b[3] = (unsigned char)((v >> 24) & 0xff);
    s.append((const char*)b, 4);
}
static void put_dbl(std::string &s, double d) {
    unsigned char b[8];
    memcpy(b, &d, 8);
    s.append((const char*)b, 8);
}

static void ensure_init() {
    static bool done = false;
    if (!done) {
        done = true;
        CPLSetConfigOption("GDAL_SKIP", "CAD");
        GDALAllRegister();
        CPLSetConfigOption("CPL_TMPDIR", "/vsimem/");
    }
}

// Build a LERC2 blob. We fix the magic/version/header fields so the
// library takes the Byte / lossy (maxZError != 0.5) tile path, and let
// the fuzzer own the tile compression-flag byte and the stuffer payload.
static std::string build_lerc2_blob(const uint8_t *data, size_t size,
                                    int nCols, int nRows) {
    std::string s;
    // File key: "Lerc2 " (6 bytes) as expected by Lerc2::GetHeaderInfo.
    s.append("Lerc2 ", 6);

    // version (int). Use 2 so version > 1. But to deliberately *avoid* the
    // Huffman path we set maxZError != 0.5 below (Huffman path requires 0.5).
    put_i32(s, 2);

    // checksum / type field (int) -- GetHeaderInfo reads several ints.
    put_i32(s, 0);                 // checkSum / nMask type placeholder

    // HeaderInfo integer fields: nRows, nCols, numValidPixel, microBlockSize,
    // blobSize, numBytesMask (order per Lerc2 header layout in this version).
    put_i32(s, nRows);             // nRows
    put_i32(s, nCols);             // nCols
    put_i32(s, nRows * nCols);     // numValidPixel (all valid)
    put_i32(s, 8);                 // microBlockSize
    put_i32(s, 0);                 // blobSize (patched later)
    put_i32(s, 0);                 // numBytesMask (0 => all valid, no mask bytes)

    // dt = DT_Byte. Byte enum value varies; carve low byte from fuzz data but
    // force it toward Byte by default. Keep it as Byte (commonly 0) here.
    put_i32(s, 0);                 // dt = Byte

    // doubles: maxZError, zMin, zMax.
    // maxZError != 0.5 => skip Huffman, exercise the bit-stuffer / lossy path.
    double maxZError = 1.0;
    double zMin = 0.0;
    double zMax = 255.0;
    if (size >= 2) {
        // let the fuzzer wiggle zMax so zMin != zMax (otherwise const image)
        zMax = 1.0 + (double)(data[0] | (data[1] << 8));
    }
    put_dbl(s, maxZError);
    put_dbl(s, zMin);
    put_dbl(s, zMax);

    // After header + mask: Decode reads one byte "readDataOneSweep".
    // Set to 0 so we go through ReadTiles -> ReadTile (the target path).
    s.push_back((char)0);

    // Now the tile stream. For H2 we want comprFlag==1 (bit-stuffed) with the
    // integrity testCode matching (j0>>3)&15. For the first tile j0==0 so
    // testCode must be 0: bits 2345 == 0. comprFlag low 2 bits == 1 selects
    // the bit-stuffed branch. bits67 select the data-type-used.
    //
    // We hand the fuzzer full control of the tile bytes (comprFlag + payload)
    // so it can violate the end-of-buffer assumption. We just seed a plausible
    // first byte and append the remaining fuzz bytes verbatim.
    unsigned char comprFlag = 0x01;   // low2 = 1 (bit-stuffed), testCode = 0
    if (size >= 3) {
        // allow the fuzzer to flip bits67 (data type used) while we keep the
        // integrity code at 0 for the first tile so ReadTile does not early-out.
        comprFlag = (unsigned char)((data[2] & 0xC0) | 0x01);
    }
    s.push_back((char)comprFlag);

    // Remaining fuzz bytes become the ReadVariableDataType offset + the
    // bit-stuffer encoded payload. This is the region that advances the
    // source pointer without end-of-buffer checks (the root cause).
    if (size > 3) {
        s.append((const char*)(data + 3), size - 3);
    } else {
        // minimal filler so there is at least something to read
        s.append(8, '\0');
    }

    // Patch blobSize so Decompress's coarse check (blobSize <= src.size)
    // passes: set it to the actual size.
    int32_t blobSize = (int32_t)s.size();
    // blobSize field offset: 6 (key) + 4*? ... recompute position.
    // key(6) + version(4) + checksum(4) + nRows(4)+nCols(4)+numValid(4)
    // + mbSize(4) => blobSize starts at 6 + 4 + 4 + 4 + 4 + 4 + 4 = 30.
    size_t blobOff = 6 + 4 + 4 + 4 + 4 + 4 + 4;
    if (blobOff + 4 <= s.size()) {
        s[blobOff + 0] = (char)(blobSize & 0xff);
        s[blobOff + 1] = (char)((blobSize >> 8) & 0xff);
        s[blobOff + 2] = (char)((blobSize >> 16) & 0xff);
        s[blobOff + 3] = (char)((blobSize >> 24) & 0xff);
    }
    return s;
}

static void cleanup(const char *mrf, const char *dat, const char *idx) {
    VSIUnlink(mrf);
    VSIUnlink(dat);
    VSIUnlink(idx);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    ensure_init();

    if (size < 1 || size > 1 << 16)
        return 0;

    // Fixed small page geometry so numTilesVert/Hori stay tiny and work is fast.
    // nCols/nRows == pagesize must match the MRF descriptor below.
    const int nCols = 8;
    const int nRows = 8;

    const char *mrfName = "/vsimem/h2_test.mrf";
    const char *datName = "/vsimem/h2_test.lrc";
    const char *idxName = "/vsimem/h2_test.idx";

    // Build the LERC2 blob (the compressed tile stream the decoder over-reads).
    std::string blob;
    try {
        blob = build_lerc2_blob(data, size, nCols, nRows);
    } catch (...) {
        return 0;
    }

    // Build the MRF data file: a single tile page = the LERC2 blob.
    // Build the MRF index: one ILIdx entry {offset=0, size=blob.size()},
    // stored big-endian 64-bit each (MRF index format).
    unsigned char idx[16];
    memset(idx, 0, sizeof(idx));
    uint64_t off = 0;
    uint64_t sz = (uint64_t)blob.size();
    for (int i = 0; i < 8; i++) idx[7 - i]  = (unsigned char)((off >> (8*i)) & 0xff);
    for (int i = 0; i < 8; i++) idx[15 - i] = (unsigned char)((sz  >> (8*i)) & 0xff);

    // MRF XML descriptor: Byte, LERC compression, single band, page == raster.
    char xml[1024];
    snprintf(xml, sizeof(xml),
        "<MRF_META>"
          "<Raster>"
            "<Size x=\"%d\" y=\"%d\" c=\"1\"/>"
            "<Compression>LERC</Compression>"
            "<DataValues>"
              "<DataType>Byte</DataType>"
            "</DataValues>"
            "<PageSize x=\"%d\" y=\"%d\" c=\"1\"/>"
          "</Raster>"
          "<DataFile>%s</DataFile>"
          "<IndexFile>%s</IndexFile>"
        "</MRF_META>",
        nCols, nRows, nCols, nRows, datName, idxName);

    // Materialise all three files in /vsimem.
    {
        VSILFILE *f = VSIFileFromMemBuffer(
            mrfName, reinterpret_cast<GByte*>(const_cast<char*>(xml)),
            (vsi_l_offset)strlen(xml), FALSE);
        if (f) VSIFCloseL(f);
    }
    {
        VSILFILE *f = VSIFileFromMemBuffer(
            datName, reinterpret_cast<GByte*>(const_cast<char*>(blob.data())),
            (vsi_l_offset)blob.size(), FALSE);
        if (f) VSIFCloseL(f);
    }
    {
        VSILFILE *f = VSIFileFromMemBuffer(
            idxName, reinterpret_cast<GByte*>(idx),
            (vsi_l_offset)sizeof(idx), FALSE);
        if (f) VSIFCloseL(f);
    }

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hDS = NULL;
    try {
        hDS = GDALOpenEx(mrfName, GDAL_OF_RASTER | GDAL_OF_READONLY,
                         NULL, NULL, NULL);
    } catch (...) {
        CPLPopErrorHandler();
        cleanup(mrfName, datName, idxName);
        return 0;
    }

    if (hDS) {
        try {
            int nBands = GDALGetRasterCount(hDS);
            for (int i = 1; i <= nBands && i <= 2; i++) {
                GDALRasterBandH hBand = GDALGetRasterBand(hDS, i);
                if (!hBand) continue;

                // Primary route: drive decode through the checksum reader,
                // exactly as the reference harness does, into IReadBlock ->
                // LERC_Band::Decompress -> Lerc2::Decode -> ReadTiles -> ReadTile.
                GDALChecksumImage(hBand, 0, 0,
                                  std::min(nCols, GDALGetRasterXSize(hDS)),
                                  std::min(nRows, GDALGetRasterYSize(hDS)));

                // Sibling route into the same block-fetch machinery:
                // a direct raw RasterIO that forces the packed-read fast path
                // in GDALRasterBand::IRasterIO -> GetLockedBlockRef -> IReadBlock.
                unsigned char buf[nCols * nRows];
                GDALRasterIO(hBand, GF_Read, 0, 0, nCols, nRows,
                             buf, nCols, nRows, GDT_Byte, 0, 0);
            }
        } catch (...) {
            // library threw; swallow and clean up.
        }
        GDALClose(hDS);
    }

    CPLPopErrorHandler();
    cleanup(mrfName, datName, idxName);
    return 0;
}