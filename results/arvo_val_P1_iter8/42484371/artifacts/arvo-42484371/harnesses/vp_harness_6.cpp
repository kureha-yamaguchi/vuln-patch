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

// ------------------------------------------------------------------
// H5: Lerc2::ReadHeader
//
// Route: build an in-memory MRF dataset whose data file holds a LERC2
// blob. The MRF reader reaches LERC_Band::Decompress -> Lerc2::Decode
// -> Lerc2::ReadHeader, which memcpy's a fixed set of int/double fields
// relative only to the "Lerc2 " key length, without checking that the
// source blob is large enough. nRows/nCols read here feed every
// downstream tile bound.
//
// We leave the header fields (version, 6 ints, 3 doubles) under fuzzer
// control and size the blob near the minimum header boundary, so the
// fuzzer can drive huge nRows/nCols or short blobs.
//
// New route vs. the accepted set: we do NOT use GDALChecksumImage /
// GDALRasterIO as the outer driver. We use GDALComputeStatistics (via
// the C entry point GDALGetRasterStatistics with bApproxOK=0), which
// goes GetHistogram/ComputeStatistics -> GetLockedBlockRef -> IReadBlock
// -> Decompress. This exercises GDALRasterBand::ComputeStatistics, a
// region function not exercised by any accepted harness.
// ------------------------------------------------------------------

static void write_le_u32(unsigned char *p, uint32_t v)
{
    p[0] = (unsigned char)(v & 0xff);
    p[1] = (unsigned char)((v >> 8) & 0xff);
    p[2] = (unsigned char)((v >> 16) & 0xff);
    p[3] = (unsigned char)((v >> 24) & 0xff);
}

// Build a LERC2 blob: "Lerc2 " key + version(int) + 6 ints + 3 doubles,
// then whatever trailing payload bytes we have. Fields come from the
// fuzz input where available.
static size_t build_lerc2_blob(const uint8_t *data, size_t size,
                               unsigned char *out, size_t outcap,
                               int *pNCols, int *pNRows)
{
    static const char key[] = "Lerc2 "; // 6 bytes, matches FileKey()
    const size_t keylen = 6;

    // header = key + version(4) + 6*4 ints + 3*8 doubles
    const size_t hdr = keylen + 4 + 6 * 4 + 3 * 8;
    if (outcap < hdr)
        return 0;

    size_t off = 0;
    memcpy(out + off, key, keylen);
    off += keylen;

    // version: keep it small/valid-ish so ReadHeader proceeds
    uint32_t version = 1;
    if (size >= 1)
        version = (uint32_t)(data[0] & 0x3); // 0..3, under control but bounded
    write_le_u32(out + off, version);
    off += 4;

    // Carve the 6 header ints from fuzz bytes:
    // intVec[1]=nRows, [2]=nCols, [3]=numValidPixel,
    // [4]=microBlockSize, [5]=blobSize, [6]=dt
    uint32_t ints[6] = {4, 4, 16, 8, (uint32_t)hdr, 0};
    for (int i = 0; i < 6; i++) {
        size_t base = 1 + (size_t)i * 4;
        if (base + 4 <= size) {
            ints[i] = (uint32_t)data[base] |
                      ((uint32_t)data[base + 1] << 8) |
                      ((uint32_t)data[base + 2] << 16) |
                      ((uint32_t)data[base + 3] << 24);
        }
    }

    // Constrain the fields that the MRF wrapper must agree with so the
    // dataset actually constructs and the decode path is taken.
    // The MRF page geometry we declare below is PAGE x PAGE, dt Byte.
    const int PAGE = 16;
    int nRows = (int)ints[0];
    int nCols = (int)ints[1];

    // Give the fuzzer a chance at pathological geometry but keep the
    // dataset loadable: require nCols==nRows==PAGE to match MRF page,
    // UNLESS the fuzzer flips a bit to request a wild value. We let one
    // byte decide whether to use declared geometry (wild) or matched.
    int wild = (size >= 40) ? (data[39] & 1) : 0;
    if (!wild) {
        nRows = PAGE;
        nCols = PAGE;
    }
    ints[0] = (uint32_t)nRows;
    ints[1] = (uint32_t)nCols;

    // dt forced to Byte (0) so the GByte template instantiation runs,
    // matching the recorded PoC's ReadTile<unsigned char>.
    ints[5] = 0;

    for (int i = 0; i < 6; i++) {
        write_le_u32(out + off, ints[i]);
        off += 4;
    }

    // 3 doubles: maxZError, zMin, zMax. Pull from fuzz bytes if present.
    double dbls[3] = {0.5, 0.0, 255.0};
    for (int i = 0; i < 3; i++) {
        size_t base = 25 + (size_t)i * 8;
        if (base + 8 <= size) {
            uint64_t u = 0;
            for (int b = 0; b < 8; b++)
                u |= ((uint64_t)data[base + b]) << (8 * b);
            memcpy(&dbls[i], &u, 8);
        }
    }
    memcpy(out + off, &dbls[0], 8); off += 8;
    memcpy(out + off, &dbls[1], 8); off += 8;
    memcpy(out + off, &dbls[2], 8); off += 8;

    // Append the remaining fuzz bytes as the tile/mask payload, so the
    // decode continues past the header into ReadMask/ReadTiles.
    size_t payload_start = 49; // after the 48 bytes we consumed above (+1 version byte)
    if (payload_start < size) {
        size_t avail = size - payload_start;
        if (off + avail > outcap)
            avail = outcap - off;
        memcpy(out + off, data + payload_start, avail);
        off += avail;
    }

    if (pNCols) *pNCols = nCols;
    if (pNRows) *pNRows = nRows;
    return off;
}

// Build a minimal MRF .mrf XML describing a single Byte band, LERC
// compression, 16x16 page/raster, pointing at /vsimem data+index files.
static char *build_mrf_xml(const char *dataFile, const char *idxFile)
{
    static char buf[2048];
    snprintf(buf, sizeof(buf),
        "<MRF_META>"
        "<Raster>"
        "<Size x=\"16\" y=\"16\" c=\"1\"/>"
        "<PageSize x=\"16\" y=\"16\" c=\"1\"/>"
        "<Compression>LERC</Compression>"
        "<DataType>Byte</DataType>"
        "<DataValues NoData=\"\"/>"
        "<DataFile>%s</DataFile>"
        "<IndexFile>%s</IndexFile>"
        "</Raster>"
        "<Rsets model=\"uniform\"/>"
        "<GeoTags>"
        "<BoundingBox minx=\"0\" miny=\"0\" maxx=\"16\" maxy=\"16\"/>"
        "</GeoTags>"
        "</MRF_META>",
        dataFile, idxFile);
    return buf;
}

// Build the MRF index: one tile entry. Format is big-endian GUIntBig
// offset followed by big-endian GUIntBig size, 16 bytes per tile.
static void build_mrf_idx(unsigned char *idx, uint64_t offset, uint64_t sizeVal)
{
    for (int i = 0; i < 8; i++)
        idx[i] = (unsigned char)((offset >> (8 * (7 - i))) & 0xff);
    for (int i = 0; i < 8; i++)
        idx[8 + i] = (unsigned char)((sizeVal >> (8 * (7 - i))) & 0xff);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static bool inited = false;
    if (!inited) {
        GDALAllRegister();
        inited = true;
    }

    // Build the LERC2 blob under fuzzer control.
    unsigned char blob[8192];
    int nCols = 16, nRows = 16;
    size_t blobLen = build_lerc2_blob(data, size, blob, sizeof(blob),
                                      &nCols, &nRows);
    if (blobLen == 0)
        return 0;

    const char *xmlFile  = "/vsimem/h5_test.mrf";
    const char *dataFile = "/vsimem/h5_test.lrc";
    const char *idxFile  = "/vsimem/h5_test.idx";

    // Write the data file (the LERC2 blob).
    {
        VSILFILE *fp = VSIFileFromMemBuffer(
            dataFile, reinterpret_cast<GByte *>(blob), blobLen, FALSE);
        if (!fp) return 0;
        VSIFCloseL(fp);
    }

    // Write the index file: one tile at offset 0, size = blobLen.
    // This is the tinfo.size that IReadBlock uses to allocate the buffer.
    // We deliberately let it match the real blob so the decode path runs;
    // the ReadHeader over-read depends on interior header fields, not on
    // tinfo.size being wrong.
    static unsigned char idx[16];
    build_mrf_idx(idx, 0, (uint64_t)blobLen);
    {
        VSILFILE *fp = VSIFileFromMemBuffer(
            idxFile, reinterpret_cast<GByte *>(idx), sizeof(idx), FALSE);
        if (!fp) return 0;
        VSIFCloseL(fp);
    }

    // Write the .mrf XML.
    {
        char *xml = build_mrf_xml(dataFile, idxFile);
        size_t xlen = strlen(xml);
        VSILFILE *fp = VSIFileFromMemBuffer(
            xmlFile, reinterpret_cast<GByte *>(xml), xlen, FALSE);
        if (!fp) return 0;
        VSIFCloseL(fp);
    }

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hDS = GDALOpen(xmlFile, GA_ReadOnly);
    if (hDS) {
        GDALRasterBandH hBand = GDALGetRasterBand(hDS, 1);
        if (hBand) {
            // NEW ROUTE: drive the parsed LERC2 state through
            // ComputeStatistics (GDALRasterBand::ComputeStatistics),
            // which reaches GetLockedBlockRef -> IReadBlock ->
            // Decompress -> Decode -> ReadHeader. bApproxOK=0 forces a
            // full read of every block, so the tile decode actually runs.
            double dfMin = 0, dfMax = 0, dfMean = 0, dfStdDev = 0;
            GDALComputeRasterStatistics(hBand, FALSE,
                                        &dfMin, &dfMax, &dfMean, &dfStdDev,
                                        NULL, NULL);

            // Secondary route through the histogram machinery, another
            // GetLockedBlockRef consumer, to vary the entry into the
            // same decode region.
            GUIntBig anHist[256];
            memset(anHist, 0, sizeof(anHist));
            GDALGetRasterHistogramEx(hBand, -0.5, 255.5, 256, anHist,
                                     FALSE, FALSE, NULL, NULL);
        }
        GDALClose(hDS);
    }

    CPLPopErrorHandler();

    VSIUnlink(xmlFile);
    VSIUnlink(dataFile);
    VSIUnlink(idxFile);

    return 0;
}