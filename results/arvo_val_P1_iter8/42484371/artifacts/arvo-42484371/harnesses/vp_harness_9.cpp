#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <algorithm>
#include <vector>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_vsi.h"
#include "gdal_alg.h"
#include "gdal_frmts.h"

// Append a little-endian uint32 to a byte vector.
static void put_u32(std::vector<unsigned char> &v, uint32_t x) {
    v.push_back((unsigned char)(x & 0xff));
    v.push_back((unsigned char)((x >> 8) & 0xff));
    v.push_back((unsigned char)((x >> 16) & 0xff));
    v.push_back((unsigned char)((x >> 24) & 0xff));
}

// Append a little-endian uint64 to a byte vector.
static void put_u64(std::vector<unsigned char> &v, uint64_t x) {
    for (int i = 0; i < 8; i++)
        v.push_back((unsigned char)((x >> (8 * i)) & 0xff));
}

static void ensure_init() {
    static bool inited = false;
    if (!inited) {
        CPLSetConfigOption("GDAL_SKIP", "CAD");
        GDALAllRegister();
        CPLSetConfigOption("CPL_TMPDIR", "/vsimem/");
        inited = true;
    }
}

// Build the MRF .mrf XML header describing a single-tile LERC-compressed
// band whose data type we choose.  The LERC1 (V1) container (CntZImage) is
// taken when the LERC blob's magic is NOT the Lerc2 file key, which happens
// for any blob that starts with "CntZImage " or with arbitrary fuzz bytes.
static const char *g_mrf_xml =
"<MRF_META>"
  "<Raster>"
    "<Size x=\"%d\" y=\"%d\" c=\"1\"/>"
    "<Compression>LERC</Compression>"
    "<DataType>%s</DataType>"
    "<DataValues/>"
    "<PageSize x=\"%d\" y=\"%d\" c=\"1\"/>"
  "</Raster>"
  "<GeoTags>"
    "<BoundingBox minx=\"0\" miny=\"0\" maxx=\"%d\" maxy=\"%d\"/>"
  "</GeoTags>"
  "<Rsets model=\"uniform\"/>"
  "<DataFile>%s</DataFile>"
  "<IndexFile>%s</IndexFile>"
"</MRF_META>";

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    ensure_init();

    if (size < 8)
        return 0;

    // Carve controlling fields from the first bytes.  Keep them wide open so
    // the fuzzer can drive tile geometry and data type into the LERC1 decoder.
    uint8_t dtsel = data[0] & 0x07;   // which GDAL data type
    uint8_t dimsel = data[1];         // page/raster dimension selector

    // Map dtsel to an MRF DataType string.
    const char *dtname;
    switch (dtsel) {
        case 0: dtname = "Byte";    break;
        case 1: dtname = "UInt16";  break;
        case 2: dtname = "Int16";   break;
        case 3: dtname = "Int32";   break;
        case 4: dtname = "UInt32";  break;
        case 5: dtname = "Float32"; break;
        case 6: dtname = "Float64"; break;
        default: dtname = "Byte";   break;
    }

    // Small raster and a single page covering it.
    int nx = 1 + (dimsel & 0x1f);          // 1..32
    int ny = 1 + ((data[2]) & 0x1f);       // 1..32
    int px = nx;                           // single tile
    int py = ny;

    // The rest of the fuzz buffer is the LERC page payload (splice directly).
    const uint8_t *payload = data + 3;
    size_t payload_len = size - 3;

    // Unique /vsimem filenames per input to avoid state carry-over.
    static unsigned long long counter = 0;
    counter++;
    char base[64];
    snprintf(base, sizeof(base), "/vsimem/mrf_%llu", counter);

    char fn_mrf[96], fn_dat[96], fn_idx[96];
    snprintf(fn_mrf, sizeof(fn_mrf), "%s.mrf", base);
    snprintf(fn_dat, sizeof(fn_dat), "%s.lrc", base);
    snprintf(fn_idx, sizeof(fn_idx), "%s.idx", base);

    // --- write the data file: the LERC page is exactly the fuzz payload ---
    {
        VSILFILE *fp = VSIFileFromMemBuffer(
            fn_dat,
            reinterpret_cast<GByte *>(const_cast<uint8_t *>(payload)),
            static_cast<vsi_l_offset>(payload_len),
            FALSE);
        if (!fp) {
            VSIUnlink(fn_dat);
            return 0;
        }
        VSIFCloseL(fp);
    }

    // --- write the index file: one 16-byte record (offset=0, size=payload) ---
    {
        std::vector<unsigned char> idx;
        put_u64(idx, 0);                                  // tile offset
        put_u64(idx, (uint64_t)payload_len);              // tile size
        unsigned char *idxbuf =
            static_cast<unsigned char *>(CPLMalloc(idx.size() ? idx.size() : 1));
        if (idx.size())
            memcpy(idxbuf, idx.data(), idx.size());
        VSILFILE *fp = VSIFileFromMemBuffer(
            fn_idx, reinterpret_cast<GByte *>(idxbuf),
            static_cast<vsi_l_offset>(idx.size()), TRUE);
        if (!fp) {
            VSIFree(idxbuf);
            VSIUnlink(fn_dat);
            VSIUnlink(fn_idx);
            return 0;
        }
        VSIFCloseL(fp);
    }

    // --- write the .mrf XML header ---
    {
        char xml[1024];
        snprintf(xml, sizeof(xml), g_mrf_xml,
                 nx, ny, dtname, px, py, nx, ny, fn_dat, fn_idx);
        size_t xlen = strlen(xml);
        unsigned char *xbuf =
            static_cast<unsigned char *>(CPLMalloc(xlen ? xlen : 1));
        memcpy(xbuf, xml, xlen);
        VSILFILE *fp = VSIFileFromMemBuffer(
            fn_mrf, reinterpret_cast<GByte *>(xbuf),
            static_cast<vsi_l_offset>(xlen), TRUE);
        if (!fp) {
            VSIFree(xbuf);
            VSIUnlink(fn_dat);
            VSIUnlink(fn_idx);
            VSIUnlink(fn_mrf);
            return 0;
        }
        VSIFCloseL(fp);
    }

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hDS = NULL;
    try {
        hDS = GDALOpen(fn_mrf, GA_ReadOnly);
    } catch (...) {
        CPLPopErrorHandler();
        VSIUnlink(fn_mrf);
        VSIUnlink(fn_dat);
        VSIUnlink(fn_idx);
        return 0;
    }

    if (hDS) {
        try {
            int nBands = GDALGetRasterCount(hDS);
            if (nBands >= 1) {
                GDALRasterBandH hBand = GDALGetRasterBand(hDS, 1);
                if (hBand) {
                    int xs = std::min(1024, GDALGetRasterXSize(hDS));
                    int ys = std::min(1024, GDALGetRasterYSize(hDS));
                    // Drive the LERC1 (CntZImage) decode path through
                    // GDALChecksumImage -> RasterIO -> IReadBlock ->
                    // LERC_Band::Decompress -> DecompressLERC -> CntZImage.
                    GDALChecksumImage(hBand, 0, 0, xs, ys);

                    // Also exercise an alternate route into GetLockedBlockRef
                    // via ComputeRasterMinMax, not used by the checksum path
                    // the same way, to vary the outer caller.
                    double adfMinMax[2];
                    GDALComputeRasterMinMax(hBand, FALSE, adfMinMax);
                }
            }
        } catch (...) {
            // swallow library exceptions
        }
        GDALClose(hDS);
    }

    CPLPopErrorHandler();

    VSIUnlink(fn_mrf);
    VSIUnlink(fn_dat);
    VSIUnlink(fn_idx);

    return 0;
}