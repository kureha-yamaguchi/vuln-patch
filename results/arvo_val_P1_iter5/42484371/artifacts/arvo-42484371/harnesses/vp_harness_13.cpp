#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_vsi.h"
#include "gdal_alg.h"
#include "gdal_frmts.h"

// Helper: write a little-endian int32
static void put_i32(std::string &s, int32_t v) {
    unsigned char b[4];
    memcpy(b, &v, 4);
    s.append(reinterpret_cast<char*>(b), 4);
}
// Helper: write a little-endian double
static void put_f64(std::string &s, double v) {
    unsigned char b[8];
    memcpy(b, &v, 8);
    s.append(reinterpret_cast<char*>(b), 8);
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

// Build a Lerc1 (CntZImage) blob. The fuzzer owns the tile header counts and
// the raw tile bytes, so that CntZImage::read / BitStuffer::read walk past the
// header-declared counts over the end of the (tinfo.size+3) tile buffer.
//
// Lerc1 layout as consumed by CntZImage::read:
//   char[10]  "CntZImage "
//   int32     version
//   int32     type
//   int32     height
//   int32     width
//   double    maxZError
//   then a "cnt" section and a "z" section, each:
//     int32 numTilesVert, int32 numTilesHori, int32 numBytes, float maxVal
//     followed by numBytes of (optionally bit-stuffed) tile data.
static std::string build_lerc1(const uint8_t *data, size_t size,
                               int W, int H) {
    std::string s;
    s.append("CntZImage ", 10);          // magic (10 bytes incl trailing space)
    put_i32(s, 11);                        // version (CNT_Z_VER)
    put_i32(s, 8);                         // type
    put_i32(s, H);                         // height
    put_i32(s, W);                         // width
    put_f64(s, 0.0);                       // maxZError (lossless)

    // Carve controlling fields for the cnt-section header from the fuzz bytes.
    int cntTV = 1, cntTH = 1, cntNumBytes = 0;
    if (size >= 12) {
        cntTV      = (int)(int8_t)data[0];
        cntTH      = (int)(int8_t)data[1];
        cntNumBytes= (int)((data[2]) | (data[3] << 8));  // fuzzer owns numBytes
    }
    // cnt section header
    put_i32(s, cntTV);
    put_i32(s, cntTH);
    put_i32(s, cntNumBytes);
    float cntMaxVal = 1.0f;
    s.append(reinterpret_cast<char*>(&cntMaxVal), 4);

    // cnt tile payload: splice fuzz bytes directly. The header above may declare
    // more bytes than we actually append, which is exactly the over-read route
    // that CntZImage::read / BitStuffer::read walk off the end of the buffer.
    size_t off = (size >= 12) ? 4 : 0;
    size_t cntPayload = 0;
    if (off < size) {
        cntPayload = size - off;
        if (cntPayload > 48) cntPayload = 48;   // keep small / fast
        s.append(reinterpret_cast<const char*>(data + off), cntPayload);
        off += cntPayload;
    }

    // z section header; again fuzzer owns the declared counts.
    int zTV = 1, zTH = 1, zNumBytes = 0;
    if (off + 4 <= size) {
        zTV       = (int)(int8_t)data[off + 0];
        zTH       = (int)(int8_t)data[off + 1];
        zNumBytes = (int)((data[off + 2]) | (data[off + 3] << 8));
        off += 4;
    }
    put_i32(s, zTV);
    put_i32(s, zTH);
    put_i32(s, zNumBytes);
    float zMaxVal = 1.0f;
    s.append(reinterpret_cast<char*>(&zMaxVal), 4);

    // z tile payload
    if (off < size) {
        size_t zPayload = size - off;
        if (zPayload > 48) zPayload = 48;
        s.append(reinterpret_cast<const char*>(data + off), zPayload);
    }

    return s;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    ensure_init();

    if (size < 4)
        return 0;

    // Page / raster size: keep the page == raster so the whole image is a single
    // LERC tile that must be decoded. Keep it tiny for speed; the over-read is in
    // the decoder's cursor, not in a large allocation.
    const int W = 4;
    const int H = 4;

    // Build the Lerc1 container; the fuzzer drives the tile header counts and
    // the raw tile bytes inside it.
    std::string lrc = build_lerc1(data, size, W, H);

    // --- In-memory MRF: XML metadata + .idx index + .lrc data -----------------
    const char *xmlName = "/vsimem/h7.mrf";
    const char *idxName = "/vsimem/h7.idx";
    const char *dataName= "/vsimem/h7.lrc";

    // The index entry: 16 bytes big-endian  (offset:8, size:8)  per MRF .idx fmt.
    // One tile at offset 0 with size == length of our LERC1 blob.
    uint64_t tileOff = 0;
    uint64_t tileSize = (uint64_t)lrc.size();
    unsigned char idx[16];
    for (int i = 0; i < 8; i++) idx[i]     = (unsigned char)((tileOff  >> (56 - 8*i)) & 0xff);
    for (int i = 0; i < 8; i++) idx[8 + i] = (unsigned char)((tileSize >> (56 - 8*i)) & 0xff);

    char xml[1024];
    snprintf(xml, sizeof(xml),
        "<MRF_META>"
          "<Raster>"
            "<Size x=\"%d\" y=\"%d\" c=\"1\"/>"
            "<Compression>LERC</Compression>"
            "<DataType>Byte</DataType>"
            "<DataValues NoData=\"0\"/>"
            "<PageSize x=\"%d\" y=\"%d\" c=\"1\"/>"
            "<DataFile>%s</DataFile>"
            "<IndexFile>%s</IndexFile>"
          "</Raster>"
          "<GeoTags>"
            "<BoundingBox minx=\"0\" miny=\"0\" maxx=\"%d\" maxy=\"%d\"/>"
          "</GeoTags>"
        "</MRF_META>",
        W, H, W, H, dataName, idxName, W, H);

    // Materialise the three files in /vsimem. The library takes ownership of the
    // buffers (FALSE = don't take ownership -> we must keep them valid; use TRUE
    // to let VSI own a copy). We pass FALSE and supply persistent CPLStrdup/
    // CPLMalloc copies so VSI can read them; then VSIUnlink cleans up.
    {
        char *xcopy = CPLStrdup(xml);
        VSILFILE *fp = VSIFileFromMemBuffer(
            xmlName, reinterpret_cast<GByte*>(xcopy),
            (vsi_l_offset)strlen(xcopy), TRUE /*take ownership*/);
        if (fp) VSIFCloseL(fp);
    }
    {
        GByte *icopy = reinterpret_cast<GByte*>(CPLMalloc(sizeof(idx)));
        memcpy(icopy, idx, sizeof(idx));
        VSILFILE *fp = VSIFileFromMemBuffer(
            idxName, icopy, (vsi_l_offset)sizeof(idx), TRUE);
        if (fp) VSIFCloseL(fp);
    }
    {
        GByte *dcopy = reinterpret_cast<GByte*>(CPLMalloc(lrc.size() ? lrc.size() : 1));
        memcpy(dcopy, lrc.data(), lrc.size());
        VSILFILE *fp = VSIFileFromMemBuffer(
            dataName, dcopy, (vsi_l_offset)lrc.size(), TRUE);
        if (fp) VSIFCloseL(fp);
    }

    GDALDatasetH hDS = GDALOpen(xmlName, GA_ReadOnly);
    if (hDS) {
        if (GDALGetRasterCount(hDS) > 0) {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, 1);
            if (hBand) {
                // NEW ROUTE into the region: GetHistogram, which has not been
                // exercised by the accepted set. It drives GetLockedBlockRef ->
                // IReadBlock -> LERC_Band::Decompress -> DecompressLERC
                // (Lerc1 CntZImage::read / BitStuffer::read) on the Lerc1 blob,
                // reaching the same unbounded-cursor root cause along a path the
                // checksum route never took.
                GUIntBig panHist[256];
                memset(panHist, 0, sizeof(panHist));
                GDALGetRasterHistogramEx(
                    hBand,
                    -0.5, 255.5,      // dfMin, dfMax
                    256,              // nBuckets
                    panHist,
                    FALSE,            // bIncludeOutOfRange
                    FALSE,            // bApproxOK  -> forces a real read of every block
                    NULL, NULL);

                // Also drive the checksum path as a second consumer of the same
                // decoded blocks, through a different cache path.
                GDALChecksumImage(hBand, 0, 0, W, H);
            }
        }
        GDALClose(hDS);
    }

    VSIUnlink(xmlName);
    VSIUnlink(idxName);
    VSIUnlink(dataName);

    return 0;
}