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

// Helpers to push big-endian integers into the message buffer.
static void put8(std::vector<uint8_t> &v, uint8_t b) { v.push_back(b); }
static void put16(std::vector<uint8_t> &v, uint32_t x) {
    v.push_back((x >> 8) & 0xff);
    v.push_back(x & 0xff);
}
static void put24(std::vector<uint8_t> &v, uint32_t x) {
    v.push_back((x >> 16) & 0xff);
    v.push_back((x >> 8) & 0xff);
    v.push_back(x & 0xff);
}
static void put32(std::vector<uint8_t> &v, uint32_t x) {
    v.push_back((x >> 24) & 0xff);
    v.push_back((x >> 16) & 0xff);
    v.push_back((x >> 8) & 0xff);
    v.push_back(x & 0xff);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static bool inited = false;
    if (!inited) {
        GDALAllRegister();
        CPLSetConfigOption("CPL_TMPDIR", "/tmp");
        inited = true;
    }

    // Need a few control bytes to drive the template fields; the rest is
    // the PNG "payload" that becomes Section 7's data (undersized on purpose).
    if (size < 16)
        return 0;

    // Carve controlling fields directly from the fuzz bytes -- give the
    // fuzzer the full range (no clamping to "safe" values).
    //   ndpts  : number of grid points (Section 3 derived; also in DRS)
    //   nbits  : bits-per-value idrstmpl[3]
    //   idrsnum: 40 or 41 (PNG) to select the pngunpack branch
    uint32_t ndpts = ((uint32_t)data[0] << 24) | ((uint32_t)data[1] << 16) |
                     ((uint32_t)data[2] << 8) | (uint32_t)data[3];
    uint8_t  nbits = data[4];
    uint8_t  drtsel = data[5];
    // Section 3 grid (we use a simple 0 degenerate template but keep Ni/Nj
    // from the fuzzer so ndpts is driven independently where the decoder
    // cross-checks it).
    uint32_t ni = ((uint32_t)data[6] << 8) | (uint32_t)data[7];
    uint32_t nj = ((uint32_t)data[8] << 8) | (uint32_t)data[9];

    // idrsnum: 40 = PNG (JPEG-2000 is 40000 in some variants); table 5.0
    // has 40 = PNG. Alternate between 40 and 41.
    uint16_t idrsnum = (drtsel & 1) ? 41 : 40;

    // The remaining fuzz bytes are the Section 7 payload (would-be PNG blob),
    // deliberately possibly short/malformed.
    const uint8_t *payload = data + 10;
    size_t payloadLen = size - 10;

    std::vector<uint8_t> msg;

    // ------------- Section 0 (Indicator) -------------
    put8(msg, 'G'); put8(msg, 'R'); put8(msg, 'I'); put8(msg, 'B');
    put8(msg, 0);          // reserved
    put8(msg, 0);          // reserved
    put8(msg, 0);          // discipline
    put8(msg, 2);          // edition 2
    // Total length placeholder (8 bytes big-endian) -> fix up later.
    size_t totalLenPos = msg.size();
    for (int i = 0; i < 8; i++) put8(msg, 0);

    // ------------- Section 1 (Identification) -------------
    {
        std::vector<uint8_t> s;
        put32(s, 0);       // length placeholder
        put8(s, 1);        // section number
        put16(s, 0);       // originating center
        put16(s, 0);       // sub center
        put8(s, 0);        // master tables version
        put8(s, 0);        // local tables version
        put8(s, 0);        // significance of reference time
        put16(s, 2020);    // year
        put8(s, 1);        // month
        put8(s, 1);        // day
        put8(s, 0);        // hour
        put8(s, 0);        // minute
        put8(s, 0);        // second
        put8(s, 0);        // production status
        put8(s, 0);        // type of data
        uint32_t len = (uint32_t)s.size();
        s[0] = (len >> 24) & 0xff; s[1] = (len >> 16) & 0xff;
        s[2] = (len >> 8) & 0xff;  s[3] = len & 0xff;
        msg.insert(msg.end(), s.begin(), s.end());
    }

    // ------------- Section 3 (Grid Definition) -------------
    {
        std::vector<uint8_t> s;
        put32(s, 0);       // length placeholder
        put8(s, 3);        // section number
        put8(s, 0);        // source of grid definition
        put32(s, ndpts);   // number of data points (fuzzer controlled)
        put8(s, 0);        // number of octets for optional list
        put8(s, 0);        // interpretation of list
        put16(s, 0);       // grid definition template number 3.0 (lat/lon)
        // Template 3.0 body (minimal fields up to Ni/Nj). Fill with zeros
        // except Ni/Nj which we drive.
        // Shape of earth + scale/radius (15 bytes)
        for (int i = 0; i < 15; i++) put8(s, 0);
        put32(s, ni);      // Ni
        put32(s, nj);      // Nj
        // remaining template fields
        for (int i = 0; i < 40; i++) put8(s, 0);
        uint32_t len = (uint32_t)s.size();
        s[0] = (len >> 24) & 0xff; s[1] = (len >> 16) & 0xff;
        s[2] = (len >> 8) & 0xff;  s[3] = len & 0xff;
        msg.insert(msg.end(), s.begin(), s.end());
    }

    // ------------- Section 4 (Product Definition) -------------
    {
        std::vector<uint8_t> s;
        put32(s, 0);       // length placeholder
        put8(s, 4);        // section number
        put16(s, 0);       // number of coordinate values
        put16(s, 0);       // product definition template number 4.0
        // Template 4.0 body (zeros)
        for (int i = 0; i < 25; i++) put8(s, 0);
        uint32_t len = (uint32_t)s.size();
        s[0] = (len >> 24) & 0xff; s[1] = (len >> 16) & 0xff;
        s[2] = (len >> 8) & 0xff;  s[3] = len & 0xff;
        msg.insert(msg.end(), s.begin(), s.end());
    }

    // ------------- Section 5 (Data Representation) -------------
    // DRT 5.40 / 5.41 PNG: this is what routes g2_unpack7 -> pngunpack.
    {
        std::vector<uint8_t> s;
        put32(s, 0);       // length placeholder
        put8(s, 5);        // section number
        put32(s, ndpts);   // number of data points (fuzzer controlled)
        put16(s, idrsnum); // data representation template number (40/41 PNG)
        // Template 5.40/5.41 body:
        //   reference value (4 bytes IEEE), binary scale (2), decimal scale(2),
        //   number of bits (1), type of original field (1),
        //   bit-map indicator (1 -- for PNG template)
        put32(s, 0);       // reference value (IEEE, 0.0)
        put16(s, 0);       // binary scale factor
        put16(s, 0);       // decimal scale factor
        put8(s, nbits);    // bits per value (idrstmpl[3], fuzzer controlled)
        put8(s, 0);        // type of original field values
        uint32_t len = (uint32_t)s.size();
        s[0] = (len >> 24) & 0xff; s[1] = (len >> 16) & 0xff;
        s[2] = (len >> 8) & 0xff;  s[3] = len & 0xff;
        msg.insert(msg.end(), s.begin(), s.end());
    }

    // ------------- Section 6 (Bit-Map) -------------
    {
        std::vector<uint8_t> s;
        put32(s, 0);       // length placeholder
        put8(s, 6);        // section number
        put8(s, 255);      // bit-map indicator: 255 = no bitmap
        uint32_t len = (uint32_t)s.size();
        s[0] = (len >> 24) & 0xff; s[1] = (len >> 16) & 0xff;
        s[2] = (len >> 8) & 0xff;  s[3] = len & 0xff;
        msg.insert(msg.end(), s.begin(), s.end());
    }

    // ------------- Section 7 (Data) -------------
    // Holds the (short / malformed) PNG blob. We declare lensec honestly as
    // the section's own byte count, but the point is that ndpts*nbits implied
    // by Sections 3/5 can exceed what this blob actually contains, so the
    // pngunpack -> gbits path over cpack reads past the buffer.
    {
        std::vector<uint8_t> s;
        put32(s, 0);       // length placeholder
        put8(s, 7);        // section number
        for (size_t i = 0; i < payloadLen; i++)
            s.push_back(payload[i]);
        uint32_t len = (uint32_t)s.size();
        s[0] = (len >> 24) & 0xff; s[1] = (len >> 16) & 0xff;
        s[2] = (len >> 8) & 0xff;  s[3] = len & 0xff;
        msg.insert(msg.end(), s.begin(), s.end());
    }

    // ------------- Section 8 (End) -------------
    put8(msg, '7'); put8(msg, '7'); put8(msg, '7'); put8(msg, '7');

    // Fix up total length (8-byte big-endian field; store low 32 bits).
    uint64_t total = msg.size();
    msg[totalLenPos + 0] = (total >> 56) & 0xff;
    msg[totalLenPos + 1] = (total >> 48) & 0xff;
    msg[totalLenPos + 2] = (total >> 40) & 0xff;
    msg[totalLenPos + 3] = (total >> 32) & 0xff;
    msg[totalLenPos + 4] = (total >> 24) & 0xff;
    msg[totalLenPos + 5] = (total >> 16) & 0xff;
    msg[totalLenPos + 6] = (total >> 8) & 0xff;
    msg[totalLenPos + 7] = total & 0xff;

    // Hand the crafted GRIB2 message to the real public API.
    const char *fname = "/vsimem/grib_png_h3.grib2";
    VSILFILE *fp = VSIFileFromMemBuffer(
        fname, reinterpret_cast<GByte *>(msg.data()),
        static_cast<vsi_l_offset>(msg.size()), FALSE);
    if (!fp) {
        return 0;
    }
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    const char *const drivers[] = { "GRIB", nullptr };
    GDALDatasetH hDS = GDALOpenEx(
        fname, GDAL_OF_RASTER | GDAL_OF_READONLY, drivers, nullptr, nullptr);

    if (hDS) {
        // Drive the data further through band reads to reach LoadData ->
        // ReadGribData -> ReadGrib2Record for later bands/subgrids as well.
        int nBands = GDALGetRasterCount(hDS);
        for (int b = 1; b <= nBands && b <= 4; b++) {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, b);
            if (!hBand) continue;
            int nx = GDALGetRasterBandXSize(hBand);
            int ny = GDALGetRasterBandYSize(hBand);
            if (nx > 0 && ny > 0 && (int64_t)nx * ny <= 1 << 20) {
                std::vector<double> buf((size_t)nx * ny, 0.0);
                GDALRasterIO(hBand, GF_Read, 0, 0, nx, ny,
                             buf.data(), nx, ny, GDT_Float64, 0, 0);
            }
        }
        GDALClose(hDS);
    }

    CPLPopErrorHandler();
    VSIUnlink(fname);
    return 0;
}