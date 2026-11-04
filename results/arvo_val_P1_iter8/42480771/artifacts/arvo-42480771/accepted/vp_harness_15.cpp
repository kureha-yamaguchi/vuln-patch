#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_error.h"
#include "cpl_vsi.h"

// Helpers to emit big-endian integers into a byte vector.
static void put_u8(std::vector<uint8_t> &v, uint8_t x) { v.push_back(x); }
static void put_u16(std::vector<uint8_t> &v, uint32_t x) {
    v.push_back((x >> 8) & 0xff);
    v.push_back(x & 0xff);
}
static void put_u32(std::vector<uint8_t> &v, uint32_t x) {
    v.push_back((x >> 24) & 0xff);
    v.push_back((x >> 16) & 0xff);
    v.push_back((x >> 8) & 0xff);
    v.push_back(x & 0xff);
}

// Build a GRIB2 message using the PNG Data Representation Template (5.41),
// so g2_unpack7 routes to the PNG branch -> dec_png -> pngunpack -> gbits.
// The controlling fields (nx, ny => ndpts; nbits; section-7 length and the
// PNG payload) are carved from the fuzz input and NOT clamped, so the fuzzer
// can drive an ndpts/nbits that is inconsistent with the actual PNG stream.
static void build_grib2_png(std::vector<uint8_t> &msg,
                            const uint8_t *data, size_t size)
{
    // Carve controlling fields from the first bytes.
    uint32_t nx = 1, ny = 1, nbits = 8;
    uint16_t drtNum = 41;  // default PNG template
    size_t off = 0;
    auto take = [&](uint32_t def) -> uint32_t {
        if (off + 4 <= size) {
            uint32_t r = (uint32_t(data[off]) << 24) |
                         (uint32_t(data[off + 1]) << 16) |
                         (uint32_t(data[off + 2]) << 8) |
                         (uint32_t(data[off + 3]));
            off += 4;
            return r;
        }
        return def;
    };
    nx = take(1);
    ny = take(1);
    nbits = take(8);
    if (off + 1 <= size) {
        // Let the fuzzer flip between PNG (41) and JPEG2000 (40) and bogus.
        drtNum = data[off++];
    }

    // The remaining bytes are the "section 7" payload (the compressed stream).
    const uint8_t *payload = (off <= size) ? data + off : data;
    size_t payloadLen = (off <= size) ? size - off : 0;
    // Cap payload to keep per-input work small.
    if (payloadLen > 4096) payloadLen = 4096;

    // ---- Section 0 (Indicator) : "GRIB", reserved(2), discipline(1),
    //      edition(1=2), total length(8) ----
    std::vector<uint8_t> body;  // sections 1..7 (we patch sec0 length later)

    // ---- Section 1 (Identification): length 21 ----
    {
        std::vector<uint8_t> s;
        put_u8(s, 1);              // section number
        put_u16(s, 0);             // centre
        put_u16(s, 0);             // subcentre
        put_u8(s, 2);              // master tables version
        put_u8(s, 1);              // local tables version
        put_u8(s, 0);              // significance of ref time
        put_u16(s, 2020);          // year
        put_u8(s, 1);              // month
        put_u8(s, 1);              // day
        put_u8(s, 0);              // hour
        put_u8(s, 0);              // minute
        put_u8(s, 0);              // second
        put_u8(s, 0);              // production status
        put_u8(s, 1);              // type of data
        put_u32(body, (uint32_t)(s.size() + 4));
        body.insert(body.end(), s.begin(), s.end());
    }

    // ---- Section 3 (Grid Definition): template 3.0 (lat/lon) ----
    {
        std::vector<uint8_t> s;
        put_u8(s, 3);              // section number
        put_u8(s, 0);              // source of grid def
        put_u32(s, nx * ny);       // number of data points (ndpts source!)
        put_u8(s, 0);              // octets for optional list
        put_u8(s, 0);              // interpretation of list
        put_u16(s, 0);             // grid definition template number = 0
        // Template 3.0 body (lat/lon): emit enough entries so Nx/Ny are read.
        put_u8(s, 6);              // shape of the earth
        put_u8(s, 0);              // scale factor radius
        put_u32(s, 0);             // scaled value radius
        put_u8(s, 0);              // scale factor major
        put_u32(s, 0);             // scaled value major
        put_u8(s, 0);              // scale factor minor
        put_u32(s, 0);             // scaled value minor
        put_u32(s, nx);            // Ni (number of points along parallel)
        put_u32(s, ny);            // Nj (number of points along meridian)
        put_u32(s, 0);             // basic angle
        put_u32(s, 0xffffffff);    // subdivisions
        put_u32(s, 0);             // La1
        put_u32(s, 0);             // Lo1
        put_u8(s, 0x30);           // resolution/component flags
        put_u32(s, 0);             // La2
        put_u32(s, 1000000);       // Lo2
        put_u32(s, 1000);          // Di
        put_u32(s, 1000);          // Dj
        put_u8(s, 0);              // scanning mode
        put_u32(body, (uint32_t)(s.size() + 4));
        body.insert(body.end(), s.begin(), s.end());
    }

    // ---- Section 4 (Product Definition): template 4.0 ----
    {
        std::vector<uint8_t> s;
        put_u8(s, 4);              // section number
        put_u16(s, 0);             // number of coordinate values
        put_u16(s, 0);             // product definition template number = 0
        // Template 4.0 body (15 octets minimal-ish)
        put_u8(s, 0);              // parameter category
        put_u8(s, 0);              // parameter number
        put_u8(s, 0);              // type of generating process
        put_u8(s, 0);              // background process
        put_u8(s, 0);              // analysis/forecast process
        put_u16(s, 0);             // hours after ref time
        put_u8(s, 0);              // minutes after ref time
        put_u8(s, 1);              // indicator of unit of time range
        put_u32(s, 0);             // forecast time
        put_u8(s, 1);              // type of first fixed surface
        put_u8(s, 0);              // scale factor of first surface
        put_u32(s, 0);             // scaled value of first surface
        put_u8(s, 0xff);           // type of second fixed surface
        put_u8(s, 0xff);           // scale factor of second surface
        put_u32(s, 0xffffffff);    // scaled value of second surface
        put_u32(body, (uint32_t)(s.size() + 4));
        body.insert(body.end(), s.begin(), s.end());
    }

    // ---- Section 5 (Data Representation): PNG template 5.41/5.40 ----
    {
        std::vector<uint8_t> s;
        put_u8(s, 5);              // section number
        put_u32(s, nx * ny);       // number of data points (ndpts!)
        put_u16(s, drtNum);        // data representation template number
        // Template 5.41 / 5.40 body:
        //  ref value (4, IEEE float), binary scale (2), decimal scale (2),
        //  number of bits (1), type of original field (1)
        put_u32(s, 0);             // reference value
        put_u16(s, 0);             // binary scale factor
        put_u16(s, 0);             // decimal scale factor
        put_u8(s, (uint8_t)(nbits & 0xff)); // bits per value (idrstmpl[3])
        put_u8(s, 0);              // type of original field values
        put_u32(body, (uint32_t)(s.size() + 4));
        body.insert(body.end(), s.begin(), s.end());
    }

    // ---- Section 6 (Bitmap): no bitmap ----
    {
        std::vector<uint8_t> s;
        put_u8(s, 6);              // section number
        put_u8(s, 255);            // bitmap indicator = 255 (no bitmap)
        put_u32(body, (uint32_t)(s.size() + 4));
        body.insert(body.end(), s.begin(), s.end());
    }

    // ---- Section 7 (Data): length + section number + fuzzed payload ----
    {
        std::vector<uint8_t> s;
        put_u8(s, 7);              // section number
        for (size_t i = 0; i < payloadLen; i++) s.push_back(payload[i]);
        put_u32(body, (uint32_t)(s.size() + 4));
        body.insert(body.end(), s.begin(), s.end());
    }

    // ---- Section 8 (End): "7777" ----
    body.push_back('7');
    body.push_back('7');
    body.push_back('7');
    body.push_back('7');

    // ---- Assemble full message with Section 0 ----
    // Section 0 is 16 octets: "GRIB" + reserved(2) + discipline(1) +
    // edition(1) + total length(8).
    uint64_t totalLen = 16 + body.size();
    msg.clear();
    msg.push_back('G');
    msg.push_back('R');
    msg.push_back('I');
    msg.push_back('B');
    msg.push_back(0);          // reserved
    msg.push_back(0);          // reserved
    msg.push_back(0);          // discipline (meteorological)
    msg.push_back(2);          // edition number = 2
    for (int i = 7; i >= 0; i--)
        msg.push_back((uint8_t)((totalLen >> (8 * i)) & 0xff));
    msg.insert(msg.end(), body.begin(), body.end());
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static bool initialized = false;
    if (!initialized) {
        GDALAllRegister();
        CPLSetConfigOption("CPL_TMPDIR", "/tmp");
        // During fuzzing GRIBDataset::Open skips Identify, so any GRIB-ish
        // file reaches the parser.
        initialized = true;
    }

    if (size < 4)
        return 0;

    std::vector<uint8_t> msg;
    try {
        build_grib2_png(msg, data, size);
    } catch (...) {
        return 0;
    }
    if (msg.empty())
        return 0;

    const char *fname = "/vsimem/grib_png_test.grib2";
    VSILFILE *fp = VSIFileFromMemBuffer(
        fname, reinterpret_cast<GByte *>(msg.data()), msg.size(), FALSE);
    if (fp)
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hDS = nullptr;
    try {
        hDS = GDALOpenEx(fname, GDAL_OF_RASTER | GDAL_OF_READONLY,
                         nullptr, nullptr, nullptr);
    } catch (...) {
        CPLPopErrorHandler();
        VSIUnlink(fname);
        return 0;
    }

    if (hDS) {
        try {
            // Route through GRIBRasterBand::LoadData, the OTHER caller of
            // ReadGribData (besides GRIBDataset::Open). Issuing a block read
            // / RasterIO drives LoadData -> ReadGribData -> ReadGrib2Record
            // -> unpk_grib2 -> g2_getfld -> g2_unpack7 (PNG branch) ->
            // pngunpack -> gbits, a distinct entry path from the anchor.
            int nBands = GDALGetRasterCount(hDS);
            for (int b = 1; b <= nBands && b <= 4; b++) {
                GDALRasterBandH hBand = GDALGetRasterBand(hDS, b);
                if (!hBand)
                    continue;
                int nXSize = GDALGetRasterBandXSize(hBand);
                int nYSize = GDALGetRasterBandYSize(hBand);
                if (nXSize <= 0 || nYSize <= 0)
                    continue;

                int nBlockXSize = 0, nBlockYSize = 0;
                GDALGetBlockSize(hBand, &nBlockXSize, &nBlockYSize);

                // Drive LoadData via a direct block read (reaches the data
                // unpacker without needing a full-raster buffer).
                if (nBlockXSize > 0 && nBlockYSize > 0) {
                    (void)GDALReadBlock(hBand, 0, 0, nullptr);
                }

                // Also exercise a small RasterIO window to hit LoadData's
                // other entry logic.
                int rx = nXSize > 8 ? 8 : nXSize;
                int ry = nYSize > 8 ? 8 : nYSize;
                std::vector<double> buf((size_t)rx * ry);
                (void)GDALRasterIO(hBand, GF_Read, 0, 0, rx, ry,
                                   buf.data(), rx, ry, GDT_Float64, 0, 0);
            }
        } catch (...) {
            // swallow
        }
        try {
            GDALClose(hDS);
        } catch (...) {
        }
    }

    CPLPopErrorHandler();
    VSIUnlink(fname);
    return 0;
}