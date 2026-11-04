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

// Build a GRIB2 message with Section 5 using DRT 5.41 (PNG packing).
// The fuzzer controls: ndpts (Section 3 grid point count), the DRS
// template fields (incl. nbits = idrstmpl[3]), and the Section 7
// contents/length. None are clamped, so pngunpack/gbits see counts that
// may exceed what the Section 7 / allocated buffer actually holds.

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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static bool inited = false;
    if (!inited) {
        GDALAllRegister();
        inited = true;
    }

    // Carve controlling fields from the front of the fuzz input.
    // Leave the rest as the Section 7 payload (the "PNG" blob).
    if (size < 16)
        return 0;

    size_t off = 0;
    auto take8 = [&](uint8_t dflt) -> uint8_t {
        if (off < size) return data[off++];
        return dflt;
    };
    auto take16 = [&](uint16_t dflt) -> uint16_t {
        uint16_t v = dflt;
        if (off + 1 < size) { v = (data[off] << 8) | data[off + 1]; off += 2; }
        return v;
    };
    auto take32 = [&](uint32_t dflt) -> uint32_t {
        uint32_t v = dflt;
        if (off + 3 < size) {
            v = (uint32_t(data[off]) << 24) | (uint32_t(data[off+1]) << 16) |
                (uint32_t(data[off+2]) << 8) | uint32_t(data[off+3]);
            off += 4;
        }
        return v;
    };

    // Grid point count (Section 3) — controls ndpts in g2_unpack7/pngunpack.
    uint32_t ndpts = take32(0x00000010);
    // Nx / Ny for the grid (metaData->gds requires >=1 each for Open to
    // proceed to band creation path in some versions; keep them small but
    // nonzero-ish, still fuzzer-controlled).
    uint16_t Nx = take16(4);
    uint16_t Ny = take16(4);
    // DRT template number: force PNG family (40 or 41).
    uint8_t drtSel = take8(0);
    uint16_t idrsnum = (drtSel & 1) ? 41 : 40;
    // nbits = idrstmpl[3] — bits per value, fuzzer-controlled, unclamped.
    uint8_t nbits = take8(16);
    // binary/decimal scale factors (ignored for overflow but kept fuzzable).
    uint16_t binscale = take16(0);
    uint16_t decscale = take16(0);

    // Remaining bytes become the Section 7 "PNG" payload.
    const uint8_t *payload = data + off;
    size_t payloadLen = (off <= size) ? (size - off) : 0;

    std::vector<uint8_t> msg;

    // ---- Section 0 (Indicator Section), 16 bytes ----
    msg.push_back('G'); msg.push_back('R'); msg.push_back('I'); msg.push_back('B');
    msg.push_back(0); msg.push_back(0);   // reserved
    msg.push_back(0);                     // discipline
    msg.push_back(2);                     // edition = 2
    // total length (8 bytes) — fill later.
    size_t totalLenPos = msg.size();
    for (int i = 0; i < 8; i++) msg.push_back(0);

    // ---- Section 1 (Identification Section) ----
    {
        std::vector<uint8_t> s;
        // length (4) placeholder, section number, then content
        // content: centre(2), subcentre(2), mastertab(1), localtab(1),
        // sig ref time(1), year(2), month,day,hour,min,sec(5), prod status(1),
        // type of data(1) = 13 fixed bytes after sec number.
        put_u16(s, 0);      // centre
        put_u16(s, 0);      // subcentre
        s.push_back(1);     // master tables version
        s.push_back(0);     // local tables version
        s.push_back(0);     // significance of ref time
        put_u16(s, 2020);   // year
        s.push_back(1);     // month
        s.push_back(1);     // day
        s.push_back(0);     // hour
        s.push_back(0);     // minute
        s.push_back(0);     // second
        s.push_back(0);     // production status
        s.push_back(0);     // type of data
        uint32_t len = 5 + (uint32_t)s.size();
        put_u32(msg, len);
        msg.push_back(1);   // section number = 1
        msg.insert(msg.end(), s.begin(), s.end());
    }

    // ---- Section 3 (Grid Definition Section), GDT 3.0 (lat/lon) ----
    {
        std::vector<uint8_t> s;
        s.push_back(0);                 // source of grid definition
        put_u32(s, ndpts);              // number of data points
        s.push_back(0);                 // number of octets for optional list
        s.push_back(0);                 // interpretation of optional list
        put_u16(s, 0);                  // grid definition template number = 0
        // GDT 3.0 body (template). Minimal: shape of earth etc. Provide
        // Nx and Ny so metadata parsing has grid dimensions.
        s.push_back(6);                 // shape of earth
        s.push_back(0);                 // scale factor radius
        put_u32(s, 0);                  // scaled value radius
        s.push_back(0);                 // scale factor major axis
        put_u32(s, 0);                  // scaled value major
        s.push_back(0);                 // scale factor minor axis
        put_u32(s, 0);                  // scaled value minor
        put_u32(s, Nx);                 // Ni (number along parallel)
        put_u32(s, Ny);                 // Nj (number along meridian)
        put_u32(s, 0);                  // basic angle
        put_u32(s, 0xffffffff);         // subdivisions
        put_u32(s, 0);                  // La1
        put_u32(s, 0);                  // Lo1
        s.push_back(0x30);              // resolution and component flags
        put_u32(s, 1000000);            // La2
        put_u32(s, 1000000);            // Lo2
        put_u32(s, 1000);               // Di
        put_u32(s, 1000);               // Dj
        s.push_back(0);                 // scanning mode
        uint32_t len = 5 + (uint32_t)s.size();
        put_u32(msg, len);
        msg.push_back(3);               // section number = 3
        msg.insert(msg.end(), s.begin(), s.end());
    }

    // ---- Section 4 (Product Definition Section), PDT 4.0 ----
    {
        std::vector<uint8_t> s;
        put_u16(s, 0);                  // number of coordinate values
        put_u16(s, 0);                  // product definition template number = 0
        // PDT 4.0 body (minimal fixed fields).
        s.push_back(0);                 // parameter category
        s.push_back(0);                 // parameter number
        s.push_back(0);                 // type of generating process
        s.push_back(0);                 // background generating process
        s.push_back(0);                 // analysis/forecast gen proc id
        put_u16(s, 0);                  // hours of obs cutoff
        s.push_back(0);                 // minutes of obs cutoff
        s.push_back(1);                 // indicator of unit of time range
        put_u32(s, 0);                  // forecast time
        s.push_back(1);                 // type of first fixed surface
        s.push_back(0);                 // scale factor of first surface
        put_u32(s, 0);                  // scaled value of first surface
        s.push_back(0xff);              // type of second fixed surface
        s.push_back(0xff);              // scale factor of second surface
        put_u32(s, 0xffffffff);         // scaled value of second surface
        uint32_t len = 5 + (uint32_t)s.size();
        put_u32(msg, len);
        msg.push_back(4);               // section number = 4
        msg.insert(msg.end(), s.begin(), s.end());
    }

    // ---- Section 5 (Data Representation Section), DRT 5.40/5.41 (PNG) ----
    {
        std::vector<uint8_t> s;
        put_u32(s, ndpts);              // number of data points
        put_u16(s, idrsnum);            // data representation template = 40/41
        // DRT 5.41/5.40 body:
        //   reference value (4, IEEE float),
        //   binary scale factor (2),
        //   decimal scale factor (2),
        //   number of bits (1) = nbits = idrstmpl[3],
        //   type of original field values (1).
        put_u32(s, 0x00000000);         // reference value (0.0f)
        put_u16(s, binscale);           // binary scale factor
        put_u16(s, decscale);           // decimal scale factor
        s.push_back(nbits);             // bits per value (idrstmpl[3])
        s.push_back(0);                 // type of original field values
        uint32_t len = 5 + (uint32_t)s.size();
        put_u32(msg, len);
        msg.push_back(5);               // section number = 5
        msg.insert(msg.end(), s.begin(), s.end());
    }

    // ---- Section 6 (Bit-Map Section): no bitmap ----
    {
        std::vector<uint8_t> s;
        s.push_back(255);               // bit-map indicator = 255 (no bitmap)
        uint32_t len = 5 + (uint32_t)s.size();
        put_u32(msg, len);
        msg.push_back(6);               // section number = 6
        msg.insert(msg.end(), s.begin(), s.end());
    }

    // ---- Section 7 (Data Section): PNG blob, length = fuzz payload length ----
    // The length declared here, and the actual bytes, are fuzzer-controlled.
    // pngunpack is handed cgrib+ipos and lensec, then tries to decode a PNG
    // of the claimed size and gbits-expand nbits*ndpts bits — exactly the
    // unchecked-length assumption this harness probes, on the PNG branch.
    {
        std::vector<uint8_t> s;
        s.insert(s.end(), payload, payload + payloadLen);
        uint32_t len = 5 + (uint32_t)s.size();
        put_u32(msg, len);
        msg.push_back(7);               // section number = 7
        msg.insert(msg.end(), s.begin(), s.end());
    }

    // ---- Section 8 (End Section) "7777" ----
    msg.push_back('7'); msg.push_back('7'); msg.push_back('7'); msg.push_back('7');

    // Patch total message length (Section 0, 8-byte big-endian field).
    uint64_t total = msg.size();
    for (int i = 0; i < 8; i++) {
        msg[totalLenPos + i] = (uint8_t)((total >> (8 * (7 - i))) & 0xff);
    }

    // Hand the constructed message to GDAL via the in-memory VSI layer and
    // drive GDALOpenEx -> GRIBDataset::Open -> ReadGribData -> ReadGrib2Record
    // -> unpk_g2ncep -> g2_getfld -> g2_unpack7 -> pngunpack -> gbits.
    const char *fname = "/vsimem/grib_png_test.grib2";
    VSILFILE *fp = VSIFileFromMemBuffer(
        fname, reinterpret_cast<GByte *>(msg.data()),
        static_cast<vsi_l_offset>(msg.size()), FALSE);
    if (!fp) {
        return 0;
    }
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    const char *const allowed[] = {"GRIB", nullptr};
    GDALDatasetH hDS = GDALOpenEx(fname, GDAL_OF_RASTER | GDAL_OF_READONLY,
                                  allowed, nullptr, nullptr);
    if (hDS) {
        // Force band reads so later subgrids/bands also drive the decode path.
        int nBands = GDALGetRasterCount(hDS);
        for (int b = 1; b <= nBands && b <= 4; b++) {
            GDALRasterBandH hB = GDALGetRasterBand(hDS, b);
            if (!hB) continue;
            int nXSize = GDALGetRasterBandXSize(hB);
            int nYSize = GDALGetRasterBandYSize(hB);
            if (nXSize > 0 && nYSize > 0 && nXSize <= 256 && nYSize <= 256) {
                std::vector<double> buf((size_t)nXSize * nYSize, 0.0);
                GDALRasterIO(hB, GF_Read, 0, 0, nXSize, nYSize,
                             buf.data(), nXSize, nYSize, GDT_Float64, 0, 0);
            }
        }
        GDALClose(hDS);
    }

    CPLPopErrorHandler();
    VSIUnlink(fname);
    return 0;
}