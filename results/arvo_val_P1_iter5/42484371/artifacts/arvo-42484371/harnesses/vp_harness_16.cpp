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

// Route H7: Lerc1 (CntZImage) container through the MRF raw-LERC open path.
//
// We build an MRF .mrf/.idx/.lrc triple in /vsimem whose data tile is a
// hand-assembled Lerc1 "CntZImage " blob.  The fuzz bytes own the per-part
// numBytes fields and the tile payload, so LERC_Band::DecompressLERC
// (CntZImage::read / BitStuffer::read) walks the cursor trusting header
// counts that the actual blob does not satisfy.
//
// We ALSO, as the anchor, feed the raw (data,size) bytes directly to GDALOpen
// (same byte-to-API mapping as the reference harness) so the recorded Lerc2
// PoC still reaches the known ReadTile over-read.

static void PutI32LE(std::string &s, int32_t v)
{
    for (int i = 0; i < 4; i++)
        s.push_back((char)((uint32_t)v >> (i * 8) & 0xff));
}

static void PutF64LE(std::string &s, double d)
{
    unsigned char b[8];
    memcpy(b, &d, 8);
    for (int i = 0; i < 8; i++)
        s.push_back((char)b[i]);
}

// Build a Lerc1 "CntZImage " blob. The fuzzer controls numBytes of each part
// and the tile payloads, deliberately possibly inconsistent with the header.
static std::string BuildLerc1Blob(const uint8_t *data, size_t size,
                                  int width, int height)
{
    std::string s;
    // 10-byte magic "CntZImage "
    s.append("CntZImage ");
    // version, type (ints)
    PutI32LE(s, 11);          // version
    PutI32LE(s, 8);           // type
    // height, width (ints) -- must match pagesize for the band
    PutI32LE(s, height);
    PutI32LE(s, width);
    // maxZError (double)
    PutF64LE(s, 0.0);

    // Carve controlling fields from the fuzz bytes.
    size_t off = 0;
    auto take_i32 = [&](int def) -> int {
        if (off + 4 <= size) {
            int v;
            memcpy(&v, data + off, 4);
            off += 4;
            return v;
        }
        return def;
    };
    auto take_f64 = [&](double def) -> double {
        if (off + 8 <= size) {
            double v;
            memcpy(&v, data + off, 8);
            off += 8;
            return v;
        }
        return def;
    };

    // CNT part header: numTilesVert, numTilesHori, numBytes, maxCntInImg
    int cntTV   = take_i32(1);
    int cntTH   = take_i32(1);
    int cntNB   = take_i32(0);     // fuzzer owns numBytes
    double cntMx = take_f64(1.0);
    PutI32LE(s, cntTV);
    PutI32LE(s, cntTH);
    PutI32LE(s, cntNB);
    PutF64LE(s, cntMx);

    // Z part header: numTilesVert, numTilesHori, numBytes, maxZInImg
    int zTV   = take_i32(1);
    int zTH   = take_i32(1);
    int zNB   = take_i32(0);       // fuzzer owns numBytes
    double zMx = take_f64(1.0);
    PutI32LE(s, zTV);
    PutI32LE(s, zTH);
    PutI32LE(s, zNB);
    PutF64LE(s, zMx);

    // Append whatever remains of the fuzz bytes as the tile payload for both
    // parts; this is almost always shorter than numBytes claims, which is the
    // whole point (unbounded cursor walk).
    if (off < size)
        s.append(reinterpret_cast<const char *>(data + off), size - off);

    return s;
}

static std::string BuildMRFXML(int width, int height,
                               const char *datName, const char *idxName)
{
    char buf[1024];
    snprintf(buf, sizeof(buf),
        "<MRF_META>"
        "<Raster>"
        "<Size x=\"%d\" y=\"%d\" c=\"1\"/>"
        "<Compression>LERC</Compression>"
        "<DataValues/>"
        "<DataType>Byte</DataType>"
        "<PageSize x=\"%d\" y=\"%d\" c=\"1\"/>"
        "</Raster>"
        "<DataFile>%s</DataFile>"
        "<IndexFile>%s</IndexFile>"
        "</MRF_META>",
        width, height, width, height, datName, idxName);
    return std::string(buf);
}

static void EnsureInit()
{
    static bool done = false;
    if (!done) {
        GDALAllRegister();
        done = true;
    }
}

static void DoChecksum(GDALDatasetH hDS)
{
    if (!hDS)
        return;
    int nBands = std::min(4, GDALGetRasterCount(hDS));
    for (int i = 0; i < nBands; i++) {
        GDALRasterBandH hBand = GDALGetRasterBand(hDS, i + 1);
        if (!hBand)
            continue;
        int nBlockXSize = 0, nBlockYSize = 0;
        GDALGetBlockSize(hBand, &nBlockXSize, &nBlockYSize);
        GDALChecksumImage(hBand, 0, 0,
                          std::min(256, GDALGetRasterXSize(hDS)),
                          std::min(256, GDALGetRasterYSize(hDS)));
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();
    CPLPushErrorHandler(CPLQuietErrorHandler);

    // ---- Exploration route (H7): Lerc1/CntZImage via an MRF triple ----
    // Derive a small page geometry from the fuzz bytes so the band matches.
    int width  = 8;
    int height = 8;
    if (size >= 2) {
        width  = 1 + (data[0] & 0x1f);   // 1..32
        height = 1 + (data[1] & 0x1f);   // 1..32
    }

    const char *xmlName = "/vsimem/h7.mrf";
    const char *datName = "/vsimem/h7.lrc";
    const char *idxName = "/vsimem/h7.idx";

    std::string lrc = BuildLerc1Blob(data, size, width, height);

    // Build the .idx: one tile entry. MRF idx is big-endian: offset(8) size(8).
    std::string idx;
    auto putBE64 = [&](std::string &s, uint64_t v) {
        for (int i = 7; i >= 0; i--)
            s.push_back((char)((v >> (i * 8)) & 0xff));
    };
    putBE64(idx, 0);                    // offset
    putBE64(idx, (uint64_t)lrc.size()); // size

    std::string xml = BuildMRFXML(width, height, datName, idxName);

    VSILFILE *fx = VSIFileFromMemBuffer(xmlName,
        reinterpret_cast<GByte *>(const_cast<char *>(xml.data())),
        xml.size(), FALSE);
    if (fx) VSIFCloseL(fx);
    VSILFILE *fd = VSIFileFromMemBuffer(datName,
        reinterpret_cast<GByte *>(const_cast<char *>(lrc.data())),
        lrc.size(), FALSE);
    if (fd) VSIFCloseL(fd);
    VSILFILE *fi = VSIFileFromMemBuffer(idxName,
        reinterpret_cast<GByte *>(const_cast<char *>(idx.data())),
        idx.size(), FALSE);
    if (fi) VSIFCloseL(fi);

    GDALDatasetH hMRF = GDALOpen(xmlName, GA_ReadOnly);
    if (hMRF) {
        DoChecksum(hMRF);
        GDALClose(hMRF);
    }

    VSIUnlink(xmlName);
    VSIUnlink(datName);
    VSIUnlink(idxName);

    // ---- Anchor route: raw bytes straight to GDALOpen (reference mapping) ----
    const char *rawName = "/vsimem/h7_raw";
    VSILFILE *fr = VSIFileFromMemBuffer(rawName,
        reinterpret_cast<GByte *>(const_cast<uint8_t *>(data)), size, FALSE);
    if (fr) VSIFCloseL(fr);

    GDALDatasetH hRaw = GDALOpen(rawName, GA_ReadOnly);
    if (hRaw) {
        DoChecksum(hRaw);
        GDALClose(hRaw);
    }
    VSIUnlink(rawName);

    CPLPopErrorHandler();
    return 0;
}