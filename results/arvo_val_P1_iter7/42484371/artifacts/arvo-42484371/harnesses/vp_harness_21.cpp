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

// Build a minimal tiled little-endian classic TIFF in-memory.
// The fuzzer owns the tile dimensions and the (too-short) tile payload, so
// TIFFReadTile is driven with a declared tile geometry that does not match the
// amount of data actually present -- the same "trust the declared count" root
// cause as the LERC ReadTile overrun, reached through a different container and
// a different public band-read entry point (GDALGetRasterHistogram).

static void put16(unsigned char *p, uint16_t v) { p[0] = v & 0xff; p[1] = (v >> 8) & 0xff; }
static void put32(unsigned char *p, uint32_t v) {
    p[0] = v & 0xff; p[1] = (v >> 8) & 0xff; p[2] = (v >> 16) & 0xff; p[3] = (v >> 24) & 0xff;
}

static void EnsureInit()
{
    static bool done = false;
    if (!done) {
        GDALAllRegister();
        CPLSetConfigOption("GDAL_SKIP", "CAD");
        CPLPushErrorHandler(CPLQuietErrorHandler);
        done = true;
    }
}

// Emit a tiled TIFF entry list. Returns total length written into out (must be
// large enough). Fields the fuzzer controls: image width/height, tile w/h,
// bits-per-sample index, and the compressed tile payload bytes (appended raw).
static size_t BuildTiledTiff(unsigned char *out, size_t cap,
                             uint32_t imgW, uint32_t imgH,
                             uint32_t tileW, uint32_t tileH,
                             uint16_t bitsPerSample,
                             uint16_t compression,
                             const uint8_t *payload, size_t payloadLen)
{
    if (cap < 2048) return 0;

    // Header: 8 bytes. IFD placed right after a fixed data area.
    // Layout:
    //   [0..7]    TIFF header
    //   [8..]     tile data (payload), length payloadLen
    //   after     IFD
    const size_t hdrLen = 8;
    size_t tileOff = hdrLen;
    if (payloadLen > cap - 1024) payloadLen = cap - 1024;
    memcpy(out + tileOff, payload, payloadLen);

    size_t ifdOff = tileOff + payloadLen;
    // align to 2
    if (ifdOff & 1) { out[ifdOff] = 0; ifdOff++; }

    // Header
    out[0] = 'I'; out[1] = 'I';
    put16(out + 2, 42);
    put32(out + 4, (uint32_t)ifdOff);

    // IFD entries (12 bytes each). We'll write these tags:
    //  256 ImageWidth (LONG)
    //  257 ImageLength (LONG)
    //  258 BitsPerSample (SHORT)
    //  259 Compression (SHORT)
    //  262 PhotometricInterpretation (SHORT) = 1 (BlackIsZero)
    //  277 SamplesPerPixel (SHORT) = 1
    //  322 TileWidth (LONG)
    //  323 TileLength (LONG)
    //  324 TileOffsets (LONG)   -> tileOff
    //  325 TileByteCounts (LONG)-> payloadLen (declared, may lie)
    //  339 SampleFormat (SHORT) = 1 (unsigned int)
    const uint16_t nEntries = 11;
    unsigned char *ifd = out + ifdOff;
    put16(ifd, nEntries);
    unsigned char *e = ifd + 2;

    auto addEntry = [&](uint16_t tag, uint16_t type, uint32_t count, uint32_t value) {
        put16(e + 0, tag);
        put16(e + 2, type);
        put32(e + 4, count);
        if (type == 3 /*SHORT*/ && count == 1) {
            // value packed in low 2 bytes
            put16(e + 8, (uint16_t)value);
            put16(e + 10, 0);
        } else {
            put32(e + 8, value);
        }
        e += 12;
    };

    addEntry(256, 4, 1, imgW);
    addEntry(257, 4, 1, imgH);
    addEntry(258, 3, 1, bitsPerSample);
    addEntry(259, 3, 1, compression);
    addEntry(262, 3, 1, 1);
    addEntry(277, 3, 1, 1);
    addEntry(322, 4, 1, tileW);
    addEntry(323, 4, 1, tileH);
    addEntry(324, 4, 1, (uint32_t)tileOff);
    addEntry(325, 4, 1, (uint32_t)payloadLen);
    addEntry(339, 3, 1, 1);

    // next IFD offset = 0
    put32(e, 0);
    e += 4;

    return (size_t)(e - out);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    // Carve controlling fields from the first bytes; give the fuzzer the full
    // range of tile geometry so it can declare a tile much larger than the
    // actual payload (the overread condition).
    if (size < 16) return 0;

    // Dimensions: keep image size modest so the dataset opens, but let the
    // fuzzer pick tile sizes that mismatch the payload.
    uint32_t imgW = 1 + (data[0] | ((data[1] & 0x3) << 8));   // 1..1023
    uint32_t imgH = 1 + (data[2] | ((data[3] & 0x3) << 8));   // 1..1023
    uint32_t tileW = 16u * (1 + (data[4] & 0x1f));            // multiple of 16, 16..512
    uint32_t tileH = 16u * (1 + (data[5] & 0x1f));            // multiple of 16, 16..512

    // bits per sample: 8/16/32 -> widens the per-element read (the H1 analogue)
    static const uint16_t bpsTab[4] = {8, 16, 32, 8};
    uint16_t bps = bpsTab[data[6] & 3];

    // compression: 1 (none) or 5 (LZW) or 8 (deflate) or 32773 (packbits)
    static const uint16_t compTab[4] = {1, 5, 8, 32773};
    uint16_t comp = compTab[data[7] & 3];

    const uint8_t *payload = data + 8;
    size_t payloadLen = size - 8;

    size_t cap = payloadLen + 4096;
    unsigned char *buf = static_cast<unsigned char *>(VSIMalloc(cap));
    if (!buf) return 0;
    memset(buf, 0, cap);

    size_t tiffLen = BuildTiledTiff(buf, cap, imgW, imgH, tileW, tileH,
                                    bps, comp, payload, payloadLen);
    if (tiffLen == 0) { VSIFree(buf); return 0; }

    const char *fname = "/vsimem/h8_tiled.tif";
    VSILFILE *fp = VSIFileFromMemBuffer(fname, reinterpret_cast<GByte *>(buf),
                                        static_cast<vsi_l_offset>(tiffLen), TRUE);
    if (!fp) { VSIFree(buf); return 0; }
    VSIFCloseL(fp);

    GDALDatasetH hDS = GDALOpen(fname, GA_ReadOnly);
    if (hDS) {
        const int nBands = std::min(4, GDALGetRasterCount(hDS));
        for (int i = 0; i < nBands; i++) {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, i + 1);
            if (!hBand) continue;

            // Guard against absurd block sizes that would just OOM.
            int bx = 0, by = 0;
            GDALGetBlockSize(hBand, &bx, &by);
            if (bx <= 0 || by <= 0) continue;
            if ((GIntBig)bx * by > 64 * 1024 * 1024) continue;

            // NEW ROUTE: drive the tiled block decode through the histogram
            // path (GetHistogram -> GetLockedBlockRef -> IReadBlock ->
            // TIFFReadTile), which no accepted harness exercises.
            GUIntBig anHist[256];
            memset(anHist, 0, sizeof(anHist));
            GDALGetRasterHistogramEx(hBand, -0.5, 255.5, 256, anHist,
                                     FALSE, TRUE, NULL, NULL);

            // Also a direct windowed read to hit the same tile reader via a
            // second entry (IRasterIO) with a buffer the fuzzer does not size.
            int xs = std::min(256, GDALGetRasterXSize(hDS));
            int ys = std::min(256, GDALGetRasterYSize(hDS));
            if (xs > 0 && ys > 0) {
                size_t nPix = (size_t)xs * (size_t)ys;
                if (nPix <= 1024 * 1024) {
                    void *scan = VSIMalloc(nPix * sizeof(float));
                    if (scan) {
                        GDALRasterIO(hBand, GF_Read, 0, 0, xs, ys,
                                     scan, xs, ys, GDT_Float32, 0, 0);
                        VSIFree(scan);
                    }
                }
            }
        }
        GDALClose(hDS);
    }

    VSIUnlink(fname);
    return 0;
}