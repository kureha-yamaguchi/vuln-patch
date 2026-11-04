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

// Build a minimal .mrf XML that wraps a LERC-compressed data file, so GDAL's
// MRF driver opens it and LERC_Band::Decompress runs on our fuzz-controlled
// blob. The embedded LERC2 header is crafted to steer ReadTiles into the
// TryHuffman branch (version>1, dt=Byte, maxZError==0.5, zMin!=zMax,
// readDataOneSweep=0, Huffman flag byte==1).

static const char* MRF_NAME = "/vsimem/h3.mrf";
static const char* DAT_NAME = "/vsimem/h3.lrc";
static const char* IDX_NAME = "/vsimem/h3.idx";

// Lerc2 header layout (from GetHeaderInfo / ReadHeader):
//   char fileKey[]  = "Lerc2 "
//   int version
//   int checksum (skipped by some versions) -- not present in this vintage
//   int nRows
//   int nCols
//   int numValidPixel
//   int microBlockSize
//   int blobSize
//   int dt
//   double maxZError
//   double zMin
//   double zMax
// This matches the vulnerable checkout's "Lerc2 " key + 7 ints + 3 doubles.

static void put_i32(std::vector_like_unused* u) {} // placeholder (unused)

static void append_bytes(unsigned char*& p, const void* src, size_t n) {
    memcpy(p, src, n);
    p += n;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static bool inited = false;
    if (!inited) {
        GDALAllRegister();
        CPLSetConfigOption("GDAL_SKIP", "CAD");
        inited = true;
    }

    if (size < 8)
        return 0;

    // Carve a few controlling fields from the fuzz input, but DO NOT clamp to
    // "safe" values -- the point is to let geometry/counts take the whole range.
    // We keep the MRF page geometry small/consistent so the Decompress gate
    // (img.pagesize vs header nCols/nRows) can pass, letting ReadTiles run.
    int32_t nCols = (int32_t)(data[0] & 0x1f) + 1;   // 1..32
    int32_t nRows = (int32_t)(data[1] & 0x1f) + 1;   // 1..32
    int32_t mbSize = (int32_t)(data[2] & 0x0f) + 1;  // 1..16

    // numValidPixel carved from fuzz bytes; let it be >0 to pass the const/zero
    // early-outs and reach ReadTiles. Give the fuzzer the range of the field.
    int32_t numValid;
    memcpy(&numValid, data + 3, 4 <= size - 3 ? 4 : 0);
    if ((size - 3) < 4) numValid = (int32_t)((data[3] & 0xff) | 0x1);
    if (numValid == 0) numValid = 1;

    // The remainder of the fuzz input is the Huffman code-table + data stream,
    // which ReadCodeTable/DecodeHuffman consume from the same unbounded blob.
    const uint8_t* huffPayload = data + 4;
    size_t huffPayloadLen = size - 4;

    // ---- Build the LERC2 blob ----
    // header size: 6 (key) + 7*4 (ints) + 3*8 (doubles) = 6 + 28 + 24 = 58
    const size_t HDR = 6 + 28 + 24;
    // body: 1 readDataOneSweep flag byte + 1 Huffman flag byte + payload
    size_t blobSize = HDR + 1 + 1 + huffPayloadLen;

    unsigned char* blob = (unsigned char*)CPLMalloc(blobSize);
    unsigned char* p = blob;

    // fileKey "Lerc2 " (6 bytes, matching ComputeNumBytesHeader vintage)
    append_bytes(p, "Lerc2 ", 6);

    int32_t version = 2;                 // version > 1 -> TryHuffman eligible
    int32_t checksumField = 0;           // (not read in this vintage layout)
    (void)checksumField;

    // 7 ints: version, nRows, nCols, numValidPixel, microBlockSize, blobSize, dt
    int32_t dt = 0;                      // DT_Byte == 0 -> Huffman eligible
    int32_t blobSizeI = (int32_t)blobSize;

    append_bytes(p, &version, 4);
    append_bytes(p, &nRows, 4);
    append_bytes(p, &nCols, 4);
    append_bytes(p, &numValid, 4);
    append_bytes(p, &mbSize, 4);
    append_bytes(p, &blobSizeI, 4);
    append_bytes(p, &dt, 4);

    // 3 doubles: maxZError, zMin, zMax
    double maxZError = 0.5;              // exactly 0.5 -> Huffman branch
    double zMin = 0.0;
    double zMax = 255.0;                 // zMin != zMax -> not const image
    append_bytes(p, &maxZError, 8);
    append_bytes(p, &zMin, 8);
    append_bytes(p, &zMax, 8);

    // body
    unsigned char readOneSweep = 0;     // 0 -> ReadTiles
    unsigned char huffFlag = 1;         // 1 -> decode Huffman
    append_bytes(p, &readOneSweep, 1);
    append_bytes(p, &huffFlag, 1);
    if (huffPayloadLen)
        append_bytes(p, huffPayload, huffPayloadLen);

    // ---- Write the LERC data file into /vsimem ----
    {
        VSILFILE* fp = VSIFileFromMemBuffer(DAT_NAME, blob, blobSize, FALSE);
        if (!fp) { CPLFree(blob); return 0; }
        VSIFCloseL(fp);
    }

    // ---- Write the index file: one tile, offset 0, size blobSize ----
    // MRF .idx records are 16 bytes: 8-byte big-endian offset, 8-byte BE size.
    {
        unsigned char idx[16];
        memset(idx, 0, sizeof(idx));
        uint64_t off = 0;
        uint64_t sz = (uint64_t)blobSize;
        for (int i = 0; i < 8; i++) idx[7 - i] = (unsigned char)(off >> (8 * i));
        for (int i = 0; i < 8; i++) idx[15 - i] = (unsigned char)(sz >> (8 * i));
        VSILFILE* fp = VSIFOpenL(IDX_NAME, "wb");
        if (!fp) {
            VSIUnlink(DAT_NAME);
            CPLFree(blob);
            return 0;
        }
        VSIFWriteL(idx, 1, sizeof(idx), fp);
        VSIFCloseL(fp);
    }

    // ---- Write the .mrf XML header ----
    {
        char xml[1024];
        snprintf(xml, sizeof(xml),
            "<MRF_META>"
              "<Raster>"
                "<Size x=\"%d\" y=\"%d\" c=\"1\"/>"
                "<Compression>LERC</Compression>"
                "<DataType>Byte</DataType>"
                "<DataValues NoData=\"\"/>"
                "<PageSize x=\"%d\" y=\"%d\" c=\"1\"/>"
                "<DataFile>%s</DataFile>"
                "<IndexFile>%s</IndexFile>"
              "</Raster>"
            "</MRF_META>",
            (int)nCols, (int)nRows, (int)nCols, (int)nRows,
            DAT_NAME, IDX_NAME);

        size_t xlen = strlen(xml);
        VSILFILE* fp = VSIFileFromMemBuffer(
            MRF_NAME,
            reinterpret_cast<GByte*>(const_cast<char*>(xml)),
            xlen, FALSE);
        if (!fp) {
            VSIUnlink(DAT_NAME);
            VSIUnlink(IDX_NAME);
            CPLFree(blob);
            return 0;
        }
        VSIFCloseL(fp);

        CPLPushErrorHandler(CPLQuietErrorHandler);
        GDALDatasetH hDS = GDALOpen(MRF_NAME, GA_ReadOnly);
        if (hDS) {
            int nBands = GDALGetRasterCount(hDS);
            if (nBands > 0) {
                GDALRasterBandH hBand = GDALGetRasterBand(hDS, 1);
                if (hBand) {
                    // NEW ROUTE: reach GetLockedBlockRef -> IReadBlock ->
                    // LERC_Band::Decompress -> Lerc2::Decode -> ReadTiles
                    // (Huffman) through public entry points not previously
                    // exercised by the accepted harness set.

                    // Route 1: GDALComputeRasterMinMax -> ComputeRasterMinMax
                    //          -> GetLockedBlockRef -> IReadBlock
                    double adfMinMax[2] = {0.0, 0.0};
                    GDALComputeRasterMinMax(hBand, FALSE, adfMinMax);

                    // Route 2: GDALGetRandomRasterSample ->
                    //          GetLockedBlockRef -> IReadBlock (distinct caller
                    //          of GetLockedBlockRef, drives the same decode).
                    int nSamples = 16;
                    float* pafSamples =
                        (float*)VSIMalloc(sizeof(float) * (size_t)nSamples);
                    if (pafSamples) {
                        GDALGetRandomRasterSample(hBand, nSamples, pafSamples);
                        VSIFree(pafSamples);
                    }

                    // Anchor: the original route, so the recorded PoC still
                    // reproduces when applicable.
                    GDALChecksumImage(hBand, 0, 0,
                                      GDALGetRasterXSize(hDS),
                                      GDALGetRasterYSize(hDS));
                }
            }
            GDALClose(hDS);
        }
        CPLPopErrorHandler();
    }

    VSIUnlink(MRF_NAME);
    VSIUnlink(DAT_NAME);
    VSIUnlink(IDX_NAME);
    CPLFree(blob);
    return 0;
}