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

// Build a GRIB2 message scaffold with a bitmap-present section 6 whose length
// is too small for the advertised grid point count (Nx*Ny from section 3).
// The fuzzer owns Nx, Ny and the section-6 declared length so it can violate
// the g2_unpack6/gbits buffer-length assumption (sibling hypothesis H5).
//
// Container layout (GRIB edition 2):
//   Section 0: "GRIB" + reserved(2) + discipline(1) + edition(1=2) + totlen(8)
//   Section 1: Identification
//   Section 3: Grid definition (carries Nx, Ny / ngrdpts)
//   Section 4: Product definition
//   Section 5: Data representation (simple packing, template 5.0)
//   Section 6: Bit-map section, indicator 0 = bitmap present
//   Section 7: Data
//   "7777" end marker

static void put_u16(std::vector<uint8_t>& v, uint16_t x) {
    v.push_back((x >> 8) & 0xff);
    v.push_back(x & 0xff);
}
static void put_u32(std::vector<uint8_t>& v, uint32_t x) {
    v.push_back((x >> 24) & 0xff);
    v.push_back((x >> 16) & 0xff);
    v.push_back((x >> 8) & 0xff);
    v.push_back(x & 0xff);
}
static void put_u64(std::vector<uint8_t>& v, uint64_t x) {
    for (int i = 7; i >= 0; --i)
        v.push_back((x >> (i * 8)) & 0xff);
}

static bool g_registered = false;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (!g_registered) {
        CPLSetConfigOption("GDAL_SKIP", "");
        GDALAllRegister();
        g_registered = true;
    }

    // Need a few bytes to carve controlling fields.
    if (size < 16)
        return 0;

    // Carve the controlling fields explicitly from the fuzz bytes and give
    // libFuzzer the full range (no clamping to "safe" values).
    uint32_t Nx = (uint32_t(data[0]) << 24) | (uint32_t(data[1]) << 16) |
                  (uint32_t(data[2]) << 8) | uint32_t(data[3]);
    uint32_t Ny = (uint32_t(data[4]) << 24) | (uint32_t(data[5]) << 16) |
                  (uint32_t(data[6]) << 8) | uint32_t(data[7]);
    // Declared section-6 length (fuzzer owns this; may be too small for Nx*Ny).
    uint16_t sec6len = (uint16_t(data[8]) << 8) | uint16_t(data[9]);
    // Bits-per-value for the simple-packing DRS template (idrstmpl[3]).
    uint8_t nbits = data[10];
    // Section 6 bitmap indicator; 0 means bitmap present.
    uint8_t bmapIndicator = data[11];

    // Keep the grid modest so the metadata parse that precedes LoadData does
    // not reject the dataset for being absurd; still let it exceed section-6.
    Nx &= 0x3ff; // 0..1023
    Ny &= 0x3ff; // 0..1023
    if (Nx == 0) Nx = 1;
    if (Ny == 0) Ny = 1;

    const uint8_t *payload = data + 12;
    size_t payloadLen = size - 12;

    std::vector<uint8_t> msg;

    // ---- Section 0 (16 bytes) ----
    msg.push_back('G');
    msg.push_back('R');
    msg.push_back('I');
    msg.push_back('B');
    msg.push_back(0x00); // reserved
    msg.push_back(0x00); // reserved
    msg.push_back(0x00); // discipline (meteorological)
    msg.push_back(0x02); // edition 2
    // total length placeholder (8 bytes) -- fill in later
    size_t totlenPos = msg.size();
    put_u64(msg, 0);

    // ---- Section 1 (Identification) ----
    {
        std::vector<uint8_t> s;
        // length placeholder
        s.resize(4, 0);
        s.push_back(1); // section number 1
        put_u16(s, 0);  // centre
        put_u16(s, 0);  // subcentre
        s.push_back(2); // master tables version
        s.push_back(1); // local tables version
        s.push_back(1); // significance of reference time
        put_u16(s, 2007); // year
        s.push_back(6);  // month
        s.push_back(20); // day
        s.push_back(6);  // hour
        s.push_back(0);  // minute
        s.push_back(0);  // second
        s.push_back(0);  // production status
        s.push_back(1);  // type of data
        uint32_t L = (uint32_t)s.size();
        s[0] = (L >> 24) & 0xff;
        s[1] = (L >> 16) & 0xff;
        s[2] = (L >> 8) & 0xff;
        s[3] = L & 0xff;
        msg.insert(msg.end(), s.begin(), s.end());
    }

    // ---- Section 3 (Grid Definition) -- template 3.0 (lat/lon) ----
    // ngrdpts = Nx * Ny drives g2_unpack6's gbits iteration count.
    {
        std::vector<uint8_t> s;
        s.resize(4, 0);
        s.push_back(3); // section number 3
        s.push_back(0); // source of grid definition
        put_u32(s, Nx * Ny); // number of data points (ngrdpts)
        s.push_back(0); // number of octets for optional list
        s.push_back(0); // interpretation of list
        put_u16(s, 0);  // grid definition template number = 0 (lat/lon)
        // Template 3.0 body (equirectangular). Offsets for Nx/Ny per spec:
        // octet 31-34 = Nx (Ni), octet 35-38 = Ny (Nj) within the template.
        s.push_back(6); // shape of earth
        s.push_back(0); // scale factor of radius
        put_u32(s, 0);  // scaled value of radius
        s.push_back(0); // scale factor of major axis
        put_u32(s, 0);  // scaled value of major axis
        s.push_back(0); // scale factor of minor axis
        put_u32(s, 0);  // scaled value of minor axis
        put_u32(s, Nx); // Ni (number of points along a parallel)
        put_u32(s, Ny); // Nj (number of points along a meridian)
        put_u32(s, 0);  // basic angle
        put_u32(s, 0xFFFFFFFF); // subdivisions
        put_u32(s, 0);  // La1
        put_u32(s, 0);  // Lo1
        s.push_back(0x30); // resolution and component flags
        put_u32(s, 1000000); // La2
        put_u32(s, 1000000); // Lo2
        put_u32(s, 1000);    // Di
        put_u32(s, 1000);    // Dj
        s.push_back(0x40);   // scanning mode
        uint32_t L = (uint32_t)s.size();
        s[0] = (L >> 24) & 0xff;
        s[1] = (L >> 16) & 0xff;
        s[2] = (L >> 8) & 0xff;
        s[3] = L & 0xff;
        msg.insert(msg.end(), s.begin(), s.end());
    }

    // ---- Section 4 (Product Definition) -- template 4.0 ----
    {
        std::vector<uint8_t> s;
        s.resize(4, 0);
        s.push_back(4); // section number 4
        put_u16(s, 0);  // number of coordinate values
        put_u16(s, 0);  // product definition template number = 0
        // Template 4.0 body (15 entries approx)
        s.push_back(0);  // parameter category
        s.push_back(0);  // parameter number
        s.push_back(2);  // type of generating process
        s.push_back(0);  // background process
        s.push_back(0);  // generating process id
        put_u16(s, 0);   // hours after reference time
        s.push_back(0);  // minutes after reference time
        s.push_back(1);  // indicator of unit of time range
        put_u32(s, 0);   // forecast time
        s.push_back(1);  // type of first fixed surface
        s.push_back(0);  // scale factor of first fixed surface
        put_u32(s, 0);   // scaled value of first fixed surface
        s.push_back(0xFF); // type of second fixed surface
        s.push_back(0xFF); // scale factor second
        put_u32(s, 0xFFFFFFFF); // scaled value second
        uint32_t L = (uint32_t)s.size();
        s[0] = (L >> 24) & 0xff;
        s[1] = (L >> 16) & 0xff;
        s[2] = (L >> 8) & 0xff;
        s[3] = L & 0xff;
        msg.insert(msg.end(), s.begin(), s.end());
    }

    // ---- Section 5 (Data Representation) -- template 5.0 (simple packing) --
    {
        std::vector<uint8_t> s;
        s.resize(4, 0);
        s.push_back(5); // section number 5
        put_u32(s, Nx * Ny); // number of data points (ndpts)
        put_u16(s, 0);  // data representation template number = 0 (simple)
        // Template 5.0 body
        put_u32(s, 0);  // reference value (IEEE float, 0.0)
        put_u16(s, 0);  // binary scale factor
        put_u16(s, 0);  // decimal scale factor
        s.push_back(nbits); // number of bits used for each packed value
        s.push_back(0); // type of original field values
        uint32_t L = (uint32_t)s.size();
        s[0] = (L >> 24) & 0xff;
        s[1] = (L >> 16) & 0xff;
        s[2] = (L >> 8) & 0xff;
        s[3] = L & 0xff;
        msg.insert(msg.end(), s.begin(), s.end());
    }

    // ---- Section 6 (Bit-Map) -- indicator 0 = bitmap present ----
    // We declare a section length (sec6len) that the fuzzer owns and that may
    // be smaller than what ceil(Nx*Ny/8) bitmap bytes would require; the
    // bitmap bytes come from the fuzz payload. g2_unpack6 trusts ngrdpts and
    // calls gbits over the grid point count regardless of the real byte count.
    {
        std::vector<uint8_t> s;
        s.resize(4, 0);
        s.push_back(6);             // section number 6
        s.push_back(bmapIndicator); // bit-map indicator (0 => present)

        // Append bitmap bytes from the payload. Keep the real appended length
        // modest and independent of the declared sec6len, so that the length
        // field and the physical bytes can disagree.
        size_t want = (size_t)(sec6len);
        // Cap physically appended bytes so we don't blow up memory, but still
        // allow the declared length to overstate availability.
        size_t avail = payloadLen;
        size_t phys = want;
        if (phys > avail) phys = avail;
        if (phys > 4096) phys = 4096;
        for (size_t i = 0; i < phys; ++i)
            s.push_back(payload[i]);

        // Write the DECLARED section length as the fuzzer-chosen sec6len,
        // which may exceed or undercut the physical bytes appended.
        uint32_t L = sec6len;
        s[0] = (L >> 24) & 0xff;
        s[1] = (L >> 16) & 0xff;
        s[2] = (L >> 8) & 0xff;
        s[3] = L & 0xff;
        msg.insert(msg.end(), s.begin(), s.end());
    }

    // ---- Section 7 (Data) ----
    {
        std::vector<uint8_t> s;
        s.resize(4, 0);
        s.push_back(7); // section number 7
        // Data bytes drawn from remaining payload.
        size_t off = 0;
        // offset into payload after whatever section 6 consumed
        if (payloadLen > 0) {
            size_t take = payloadLen;
            if (take > 2048) take = 2048;
            for (size_t i = 0; i < take; ++i)
                s.push_back(payload[(off + i) % payloadLen]);
        }
        uint32_t L = (uint32_t)s.size();
        s[0] = (L >> 24) & 0xff;
        s[1] = (L >> 16) & 0xff;
        s[2] = (L >> 8) & 0xff;
        s[3] = L & 0xff;
        msg.insert(msg.end(), s.begin(), s.end());
    }

    // ---- End marker "7777" ----
    msg.push_back('7');
    msg.push_back('7');
    msg.push_back('7');
    msg.push_back('7');

    // Fill in total message length in section 0.
    uint64_t totlen = (uint64_t)msg.size();
    for (int i = 0; i < 8; ++i)
        msg[totlenPos + i] = (totlen >> ((7 - i) * 8)) & 0xff;

    // Register the message as an in-memory file.
    const char *fname = "/vsimem/grib_h5.grib2";
    VSILFILE *fp = VSIFileFromMemBuffer(
        fname, reinterpret_cast<GByte *>(msg.data()), msg.size(), FALSE);
    if (!fp) {
        return 0;
    }
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hDS = nullptr;
    try {
        const char *const drivers[] = {"GRIB", nullptr};
        hDS = GDALOpenEx(fname, GDAL_OF_RASTER, drivers, nullptr, nullptr);
    } catch (...) {
        CPLPopErrorHandler();
        VSIUnlink(fname);
        return 0;
    }

    if (hDS) {
        try {
            // Divergent route: drive a band READ, which reaches
            // GRIBRasterBand::LoadData -> ReadGribData -> ReadGrib2Record ->
            // unpk_grib2 -> ... -> g2_getfld -> g2_unpack6 -> gbits.
            int nBands = GDALGetRasterCount(hDS);
            for (int b = 1; b <= nBands; ++b) {
                GDALRasterBandH hBand = GDALGetRasterBand(hDS, b);
                if (!hBand)
                    continue;
                int nXSize = GDALGetRasterBandXSize(hBand);
                int nYSize = GDALGetRasterBandYSize(hBand);
                if (nXSize <= 0 || nYSize <= 0)
                    continue;
                // Clamp the read window to a small region to keep work light,
                // but still force an actual decode of the GRIB data field.
                int rx = nXSize > 8 ? 8 : nXSize;
                int ry = nYSize > 8 ? 8 : nYSize;
                std::vector<double> buf((size_t)rx * ry, 0.0);
                GDALRasterIO(hBand, GF_Read, 0, 0, rx, ry, buf.data(), rx, ry,
                             GDT_Float64, 0, 0);
                // One band read is enough to walk the LoadData route.
                break;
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