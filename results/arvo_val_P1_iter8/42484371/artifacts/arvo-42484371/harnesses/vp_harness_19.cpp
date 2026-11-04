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

// Helpers to append little-endian primitives into a growable buffer.
static void put_bytes(std::string_view) {}

#include <string>
#include <vector>

static void appendStr(std::vector<uint8_t> &b, const char *s, size_t n) {
    for (size_t i = 0; i < n; i++) b.push_back((uint8_t)s[i]);
}
static void appendI32(std::vector<uint8_t> &b, int32_t v) {
    for (int i = 0; i < 4; i++) b.push_back((uint8_t)((v >> (8*i)) & 0xff));
}
static void appendF64(std::vector<uint8_t> &b, double d) {
    uint8_t tmp[8];
    memcpy(tmp, &d, 8);
    for (int i = 0; i < 8; i++) b.push_back(tmp[i]);
}

// Build a LERC2 blob with a chosen datatype selector and dimensions, splicing
// fuzz-controlled bytes into the tile payload region. This instantiates
// Decode<GUInt16> / Decode<float> via LERC_Band::Decompress, driving
// Lerc2::ReadTile's comprFlag==0 uncompressed branch with a non-Byte type.
static std::vector<uint8_t> buildLerc2(const uint8_t *data, size_t size,
                                       int nCols, int nRows, int dtSel,
                                       double maxZError, const uint8_t *tail,
                                       size_t tailLen) {
    std::vector<uint8_t> b;
    // file key: "Lerc2 " (6 bytes) matching ComputeNumBytesHeader layout
    appendStr(b, "Lerc2 ", 6);
    // version int
    appendI32(b, 2);
    // int vector: nRows, nCols, numValidPixel, microBlockSize, blobSize, dt
    appendI32(b, nRows);
    appendI32(b, nCols);
    int numValid = nCols * nRows;
    appendI32(b, numValid);
    appendI32(b, 8);          // microBlockSize
    appendI32(b, 0);          // blobSize placeholder (coarse check only)
    appendI32(b, dtSel);      // datatype selector (UInt16=2 / Float32=5 ...)
    // double vector: maxZError, zMin, zMax  (zMin != zMax so not const image)
    appendF64(b, maxZError);
    appendF64(b, 0.0);        // zMin
    appendF64(b, 100.0);      // zMax
    // mask section: numBytesMask == 0 means "all valid" per ReadMask convention
    appendI32(b, 0);
    // readDataOneSweep flag == 0 -> go into ReadTiles -> ReadTile
    b.push_back(0);
    // one tile byte: comprFlag with bits 2345 integrity code for j0==0 -> 0
    // comprFlag low 2 bits == 0 => uncompressed branch.
    b.push_back(0x00);
    // Append fuzz-controlled tail which will be (deliberately short) pixel data
    // read by ReadTile without an end-of-buffer check.
    if (tail && tailLen) {
        for (size_t i = 0; i < tailLen; i++) b.push_back(tail[i]);
    }
    (void)data; (void)size;
    return b;
}

static void ensureInit() {
    static bool done = false;
    if (!done) {
        CPLSetConfigOption("GDAL_SKIP", "CAD");
        GDALAllRegister();
        done = true;
    }
}

// Write a minimal MRF triplet to /vsimem so GDALOpen yields an MRF dataset
// whose single band decompresses our LERC2 blob through the LERC_Band path.
static GDALDatasetH openMRF(const std::vector<uint8_t> &blob,
                            int nCols, int nRows, const char *dtName) {
    const char *xmlFile = "/vsimem/h1_test.mrf";
    const char *datFile = "/vsimem/h1_test.lrc";
    const char *idxFile = "/vsimem/h1_test.idx";

    // MRF header XML. Single tile page the size of the raster.
    char xml[2048];
    snprintf(xml, sizeof(xml),
        "<MRF_META>"
        "<Raster>"
        "<Size x=\"%d\" y=\"%d\" c=\"1\"/>"
        "<Compression>LERC</Compression>"
        "<DataType>%s</DataType>"
        "<PageSize x=\"%d\" y=\"%d\" c=\"1\"/>"
        "</Raster>"
        "<Rsets model=\"uniform\"/>"
        "<GeoTags><BoundingBox minx=\"0\" miny=\"0\" maxx=\"%d\" maxy=\"%d\"/></GeoTags>"
        "</MRF_META>",
        nCols, nRows, dtName, nCols, nRows, nCols, nRows);

    VSIFCloseL(VSIFileFromMemBuffer(xmlFile,
        reinterpret_cast<GByte *>(const_cast<char *>(xml)),
        strlen(xml), FALSE));

    // Data file contains our LERC2 blob at offset 0.
    GByte *datCopy = static_cast<GByte *>(VSIMalloc(blob.size() ? blob.size() : 1));
    if (!datCopy) return nullptr;
    if (!blob.empty()) memcpy(datCopy, blob.data(), blob.size());
    VSIFCloseL(VSIFileFromMemBuffer(datFile, datCopy, blob.size(), TRUE));

    // Index file: one 16-byte record (GIntBig offset, GIntBig size), big-endian.
    // tinfo.size = blob.size(), tinfo.offset = 0.
    uint8_t idx[16];
    memset(idx, 0, sizeof(idx));
    uint64_t sz = (uint64_t)blob.size();
    for (int i = 0; i < 8; i++)
        idx[15 - i] = (uint8_t)((sz >> (8 * i)) & 0xff);   // size (last 8 bytes, BE)
    // offset already 0 in first 8 bytes
    GByte *idxCopy = static_cast<GByte *>(VSIMalloc(sizeof(idx)));
    if (!idxCopy) { VSIUnlink(datFile); VSIUnlink(xmlFile); return nullptr; }
    memcpy(idxCopy, idx, sizeof(idx));
    VSIFCloseL(VSIFileFromMemBuffer(idxFile, idxCopy, sizeof(idx), TRUE));

    GDALDatasetH hDS = GDALOpen(xmlFile, GA_ReadOnly);
    return hDS;
}

static void cleanup() {
    VSIUnlink("/vsimem/h1_test.mrf");
    VSIUnlink("/vsimem/h1_test.lrc");
    VSIUnlink("/vsimem/h1_test.idx");
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    ensureInit();
    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Carve controlling fields from the front of the fuzz input, giving
    // libFuzzer the whole range of each (no clamping to safe values).
    // Minimum bytes we need to pick geometry and type.
    if (size < 8) { CPLPopErrorHandler(); return 0; }

    // dt selector: the LERC2 DataType enum. The ANCHOR variant for H1 wants
    // a non-Byte type (UInt16 / Float32). We let the fuzzer roam but map the
    // common cases to the MRF data-type strings the MRF driver understands.
    uint8_t dtPick = data[0] % 4;   // 0:UInt16 1:Int16 2:Int32 3:Float32
    int dtSel;
    const char *dtName;
    switch (dtPick) {
        case 0: dtSel = 2; dtName = "UInt16";  break; // DT_UShort-ish selector
        case 1: dtSel = 1; dtName = "Int16";   break;
        case 2: dtSel = 3; dtName = "Int32";   break;
        default:dtSel = 5; dtName = "Float32"; break;
    }

    // Tile geometry (nCols/nRows) — fuzzer-owned, kept small enough that the
    // dataset opens but the per-tile pixel count can exceed the short payload.
    int nCols = 1 + (int)(data[1] % 32);
    int nRows = 1 + (int)(data[2] % 32);

    // maxZError: pick != 0.5 so the Huffman path is skipped (H1 requirement).
    // Derive from a fuzz byte but never land exactly on 0.5.
    double maxZError = 1.0 + (double)(data[3]);

    // Remaining bytes become the (deliberately short / fuzzed) tile payload
    // that ReadTile reads via *srcPtr++ without bounds checking.
    const uint8_t *tail = data + 8;
    size_t tailLen = size - 8;

    std::vector<uint8_t> blob;
    try {
        blob = buildLerc2(data, size, nCols, nRows, dtSel,
                          maxZError, tail, tailLen);
    } catch (...) {
        CPLPopErrorHandler();
        return 0;
    }

    GDALDatasetH hDS = nullptr;
    try {
        hDS = openMRF(blob, nCols, nRows, dtName);
    } catch (...) {
        cleanup();
        CPLPopErrorHandler();
        return 0;
    }

    if (!hDS) {
        cleanup();
        CPLPopErrorHandler();
        return 0;
    }

    try {
        if (GDALGetRasterCount(hDS) >= 1) {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, 1);
            if (hBand) {
                int xs = GDALGetRasterXSize(hDS);
                int ys = GDALGetRasterYSize(hDS);
                if (xs > 0 && ys > 0 && xs <= 4096 && ys <= 4096) {

                    // NEW ROUTE 1: GetHistogram -> GetLockedBlockRef ->
                    // IReadBlock -> LERC_Band::Decompress -> Decode<T> ->
                    // ReadTiles -> ReadTile. This is a not-yet-exercised
                    // public entry into the crash region (no GDALChecksumImage).
                    GUIntBig hist[16];
                    memset(hist, 0, sizeof(hist));
                    GDALGetRasterHistogramEx(hBand, 0.0, 256.0, 16, hist,
                                             FALSE, TRUE, nullptr, nullptr);

                    // NEW ROUTE 2 (sibling entry): a direct block-driving
                    // RasterIO read at non-float destination type, forcing the
                    // decode on a fresh locked block through IRasterIO's packed
                    // fast path -> GetLockedBlockRef -> IReadBlock.
                    int rxs = xs < 64 ? xs : 64;
                    int rys = ys < 64 ? ys : 64;
                    std::vector<GByte> buf((size_t)rxs * rys *
                                           GDALGetDataTypeSizeBytes(GDT_UInt16));
                    GDALRasterIO(hBand, GF_Read, 0, 0, rxs, rys,
                                 buf.data(), rxs, rys, GDT_UInt16, 0, 0);

                    // NEW ROUTE 3: ComputeRasterMinMax also traverses
                    // GetLockedBlockRef->IReadBlock for every block, another
                    // unexercised public caller of the same region.
                    double adfMinMax[2] = {0, 0};
                    GDALComputeRasterMinMax(hBand, FALSE, adfMinMax);
                }
            }
        }
    } catch (...) {
        GDALClose(hDS);
        cleanup();
        CPLPopErrorHandler();
        return 0;
    }

    GDALClose(hDS);
    cleanup();
    CPLPopErrorHandler();
    return 0;
}