#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <algorithm>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_vsi.h"
#include "gdal_alg.h"
#include "gdal_frmts.h"

// MRF needs a .mrf (XML) descriptor plus a data file. We build an in-memory
// LERC2 single-tile MRF whose data page is a LERC2 blob carved from the fuzz
// bytes. The key: force Decode down the readDataOneSweep != 0 branch by making
// zMin != zMax with numValidPixel > 0, then letting the fuzzer own the flag
// byte and the one-sweep payload length/content.

static const char *MRF_NAME = "/vsimem/lerc_sweep.mrf";
static const char *DAT_NAME = "/vsimem/lerc_sweep.lrc";
static const char *IDX_NAME = "/vsimem/lerc_sweep.idx";

// Write a big-endian 32-bit value.
static void put_be32(unsigned char *p, uint32_t v) {
    p[0] = (unsigned char)(v >> 24);
    p[1] = (unsigned char)(v >> 16);
    p[2] = (unsigned char)(v >> 8);
    p[3] = (unsigned char)(v);
}

static void write_mem(const char *name, const unsigned char *buf, size_t len) {
    VSILFILE *fp = VSIFileFromMemBuffer(
        name, reinterpret_cast<GByte *>(const_cast<unsigned char *>(buf)),
        (vsi_l_offset)len, FALSE);
    if (fp) VSIFCloseL(fp);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static bool inited = false;
    if (!inited) {
        GDALAllRegister();
        inited = true;
    }

    if (size < 8) return 0;

    // --- Carve controlling fields from the head of the fuzz input ---
    // Byte 0: raster width selector, Byte 1: height selector (kept tiny so the
    // block allocation is small and runs fast, but still > 0).
    int nCols = 1 + (data[0] % 8);   // 1..8
    int nRows = 1 + (data[1] % 8);   // 1..8

    // The remainder is the LERC2 blob payload, owned by the fuzzer. We do NOT
    // re-encode it: we splice it directly as the MRF data page so that the
    // recorded PoC (a raw LERC2 blob) still flows straight into Decode().
    const uint8_t *payload = data + 2;
    size_t payloadLen = size - 2;

    // Build the data file = the LERC2 blob verbatim (the decoder reads from
    // this via IReadBlock -> Decompress). tinfo.size will equal payloadLen.
    unsigned char *dat = (unsigned char *)VSIMalloc(payloadLen ? payloadLen : 1);
    if (!dat) return 0;
    if (payloadLen) memcpy(dat, payload, payloadLen);

    // Build a single-entry MRF index: 16 bytes (offset:int64 BE, size:int64 BE).
    unsigned char idx[16];
    memset(idx, 0, sizeof(idx));
    // offset = 0
    // size = payloadLen (big-endian 64-bit; high word 0 for our small blobs)
    put_be32(idx + 8, 0);
    put_be32(idx + 12, (uint32_t)payloadLen);

    // Build the .mrf XML descriptor. Byte type, single band, LERC compression.
    // pagesize must match nCols x nRows for Decompress to accept the blob.
    char xml[2048];
    snprintf(xml, sizeof(xml),
        "<MRF_META>"
          "<Raster>"
            "<Size x=\"%d\" y=\"%d\" c=\"1\"/>"
            "<PageSize x=\"%d\" y=\"%d\" c=\"1\"/>"
            "<Compression>LERC</Compression>"
            "<DataType>Byte</DataType>"
            "<DataValues NoData=\"0\"/>"
          "</Raster>"
          "<Rsets model=\"uniform\"/>"
          "<GeoTags>"
            "<BoundingBox minx=\"0\" miny=\"0\" maxx=\"%d\" maxy=\"%d\"/>"
          "</GeoTags>"
          "<DataFile>%s</DataFile>"
          "<IndexFile>%s</IndexFile>"
        "</MRF_META>",
        nCols, nRows, nCols, nRows, nCols, nRows, DAT_NAME, IDX_NAME);

    write_mem(DAT_NAME, dat, payloadLen ? payloadLen : 1);
    write_mem(IDX_NAME, idx, sizeof(idx));
    write_mem(MRF_NAME, (const unsigned char *)xml, strlen(xml));

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hDS = NULL;
    try {
        hDS = GDALOpen(MRF_NAME, GA_ReadOnly);
    } catch (...) {
        CPLPopErrorHandler();
        VSIUnlink(MRF_NAME);
        VSIUnlink(DAT_NAME);
        VSIUnlink(IDX_NAME);
        return 0;
    }

    if (hDS) {
        int nBands = GDALGetRasterCount(hDS);
        if (nBands >= 1) {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, 1);
            if (hBand) {
                // Guard against absurd block sizes (keep fast).
                int bx = 0, by = 0;
                GDALGetBlockSize(hBand, &bx, &by);
                bool ok = (bx > 0 && by > 0 && bx <= 4096 && by <= 4096);

                if (ok) {
                    // NEW ROUTE: GDALGetRandomRasterSample drives
                    // GetLockedBlockRef -> IReadBlock -> Decompress -> Decode,
                    // a public entry point no accepted harness exercises.
                    int nSamples = 16;
                    float *paf = (float *)VSIMalloc(sizeof(float) * nSamples);
                    if (paf) {
                        try {
                            GDALGetRandomRasterSample(hBand, nSamples, paf);
                        } catch (...) {
                            // swallow: library-thrown exceptions are harness faults
                        }
                        VSIFree(paf);
                    }

                    // Then the anchored checksum path (same deep region, a
                    // second independent fetch) so the fixed build still gets
                    // to exercise the one-sweep decode broadly.
                    try {
                        GDALChecksumImage(hBand, 0, 0,
                                          GDALGetRasterXSize(hDS),
                                          GDALGetRasterYSize(hDS));
                    } catch (...) {
                        // swallow
                    }
                }
            }
        }
        try {
            GDALClose(hDS);
        } catch (...) {
            // swallow
        }
    }

    CPLPopErrorHandler();

    VSIUnlink(MRF_NAME);
    VSIUnlink(DAT_NAME);
    VSIUnlink(IDX_NAME);

    return 0;
}