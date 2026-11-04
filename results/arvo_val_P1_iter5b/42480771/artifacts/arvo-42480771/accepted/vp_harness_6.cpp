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

// Helpers to emit big-endian integers (GRIB2 is big-endian).
static void put8(std::vector<uint8_t>& v, uint8_t b) { v.push_back(b); }
static void put16(std::vector<uint8_t>& v, uint32_t x) {
    v.push_back((x >> 8) & 0xff);
    v.push_back(x & 0xff);
}
static void put32(std::vector<uint8_t>& v, uint32_t x) {
    v.push_back((x >> 24) & 0xff);
    v.push_back((x >> 16) & 0xff);
    v.push_back((x >> 8) & 0xff);
    v.push_back(x & 0xff);
}

static void EnsureInit() {
    static bool inited = false;
    if (!inited) {
        GDALAllRegister();
        CPLSetConfigOption("GDAL_NORMALIZE_UNITS", "YES");
        inited = true;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    EnsureInit();

    // Carve controlling fields for the section-3 (grid definition) variant.
    // We need at least a few header bytes from the fuzzer to steer the
    // template selection and the grid point counts; the remainder becomes
    // the splice-in body of section 3 (and any trailing data).
    if (size < 12) {
        return 0;
    }

    // Controlling fields for g2_unpack3 / gbits over-read:
    //   gdtnum  = Grid Definition Template Number (section 3 octets 13-14)
    //   nx, ny  = grid dimensions (feed Nx*Ny => ndpts; also drive how many
    //             template octets g2_unpack3 tries to gbits out of section 3)
    //   sec3len = declared length of section 3 (can be made SHORTER than the
    //             template actually requires -> gbits walks past buffer)
    uint16_t gdtnum = (uint16_t)((data[0] << 8) | data[1]);
    uint32_t nx = (uint32_t)((data[2] << 8) | data[3]);
    uint32_t ny = (uint32_t)((data[4] << 8) | data[5]);
    uint8_t sec3len_lo = data[6]; // fuzzer owns declared section-3 length
    uint8_t nmap = data[7];       // fuzzer owns template-entry octet count hint

    // Remaining fuzzer bytes become the raw body spliced into section 3
    // (and whatever spills over). Give libFuzzer the whole range.
    const uint8_t* body = data + 8;
    size_t bodyLen = size - 8;

    std::vector<uint8_t> msg;
    msg.reserve(size + 128);

    // --- Section 0: Indicator Section ("GRIB", reserved, discipline, edition,
    //     total length) ---
    msg.push_back('G'); msg.push_back('R'); msg.push_back('I'); msg.push_back('B');
    put16(msg, 0);          // reserved
    put8(msg, 0);           // discipline (0 = Meteorological)
    put8(msg, 2);           // edition number = 2 (required path)
    // total length placeholder (8 bytes big-endian) -- fix up at end.
    size_t totalLenPos = msg.size();
    put32(msg, 0);          // high 4 bytes of 8-byte length (0)
    put32(msg, 0);          // low 4 bytes placeholder

    // --- Section 1: Identification Section ---
    // length(4) secnum(1)=1 then 16 body octets per GRIB2 spec.
    {
        std::vector<uint8_t> s1;
        put8(s1, 0);   // originating centre hi
        put8(s1, 7);   // originating centre lo (NWS)
        put16(s1, 0);  // subcentre
        put8(s1, 2);   // master tables version
        put8(s1, 1);   // local tables version
        put8(s1, 1);   // significance of ref time
        put16(s1, 2007); // year
        put8(s1, 6);   // month
        put8(s1, 20);  // day
        put8(s1, 6);   // hour
        put8(s1, 0);   // minute
        put8(s1, 0);   // second
        put8(s1, 0);   // production status
        put8(s1, 1);   // type of data
        uint32_t len = 5 + (uint32_t)s1.size();
        put32(msg, len);
        put8(msg, 1);  // section number 1
        msg.insert(msg.end(), s1.begin(), s1.end());
    }

    // --- Section 3: Grid Definition Section (the target of this harness) ---
    // Layout: length(4) secnum(1)=3 source(1) numpts(4) optlistlen(1)
    //         optlistinterp(1) gdtnum(2) <grid definition template ...>
    //
    // g2_unpack3 reads the template entries via gbits trusting the declared
    // section length and the mapgrid lengths for gdtnum. We deliberately put
    // the fuzzer in control of:
    //   - gdtnum (selects which template map / how many octets are consumed)
    //   - numpts (Nx*Ny), feeding ndpts downstream
    //   - the DECLARED section length (sec3len_lo), which we allow to be far
    //     smaller than the body we actually include, so the parser believes
    //     there are more template octets than really present.
    {
        std::vector<uint8_t> s3body;
        put8(s3body, 0);               // source of grid definition = 0 (template)
        put32(s3body, nx * ny);        // number of data points (ndpts source)
        put8(s3body, nmap);            // num octets for optional list (fuzzed)
        put8(s3body, 0);               // interpretation of optional list
        put16(s3body, gdtnum);         // grid definition template number (fuzzed)

        // Append fuzzer-owned raw bytes as the template body; this is where
        // gbits will read template entries from. Keep it short relative to
        // what some templates require so the over-read can trigger.
        size_t take = bodyLen;
        if (take > 256) take = 256;   // keep per-input work small/fast
        for (size_t i = 0; i < take; i++)
            s3body.push_back(body[i]);

        uint32_t realLen = 5 + (uint32_t)s3body.size();

        // Declared length: let the fuzzer shrink it below realLen to violate
        // the "section has enough octets" assumption. We OR in sec3len_lo so
        // the full range is reachable, but cap so it stays a plausible GRIB2
        // section length field.
        uint32_t declLen = realLen;
        // Blend fuzzer byte: sometimes under-declare, sometimes over-declare.
        declLen = (realLen & 0xFF00) | sec3len_lo;
        if (declLen == 0) declLen = realLen;

        put32(msg, declLen);           // DECLARED section length (fuzzed)
        put8(msg, 3);                  // section number 3
        msg.insert(msg.end(), s3body.begin(), s3body.end());
    }

    // --- Minimal Section 4 (Product Definition) so g2_getfld keeps walking ---
    {
        std::vector<uint8_t> s4;
        put16(s4, 0);   // number of coordinate values
        put16(s4, 0);   // product definition template number (4.0)
        // a few PDT octets (template 4.0 needs many; truncated on purpose)
        put8(s4, 0);
        put8(s4, 0);
        uint32_t len = 5 + (uint32_t)s4.size();
        put32(msg, len);
        put8(msg, 4);
        msg.insert(msg.end(), s4.begin(), s4.end());
    }

    // --- Minimal Section 5 (Data Representation), simple packing template 5.0 ---
    {
        std::vector<uint8_t> s5;
        put32(s5, nx * ny);  // number of data points
        put16(s5, 0);        // DRT number 5.0 (simple packing)
        // template 5.0 body: ref(4) binscale(2) decscale(2) nbits(1) type(1)
        put32(s5, 0);        // reference value
        put16(s5, 0);        // binary scale factor
        put16(s5, 0);        // decimal scale factor
        put8(s5, 8);         // number of bits per value
        put8(s5, 0);         // type of original field values
        uint32_t len = 5 + (uint32_t)s5.size();
        put32(msg, len);
        put8(msg, 5);
        msg.insert(msg.end(), s5.begin(), s5.end());
    }

    // --- Section 6 (Bit-Map): no bitmap ---
    {
        put32(msg, 6);   // length
        put8(msg, 6);    // section number
        put8(msg, 255);  // no bitmap
    }

    // --- Section 7 (Data Section): minimal / short ---
    {
        std::vector<uint8_t> s7;
        put8(s7, 0);
        put8(s7, 0);
        uint32_t len = 5 + (uint32_t)s7.size();
        put32(msg, len);
        put8(msg, 7);
        msg.insert(msg.end(), s7.begin(), s7.end());
    }

    // --- Section 8: End ("7777") ---
    msg.push_back('7'); msg.push_back('7'); msg.push_back('7'); msg.push_back('7');

    // Fix up total length (low 4 bytes of the 8-byte section-0 field).
    uint32_t total = (uint32_t)msg.size();
    msg[totalLenPos + 4] = (total >> 24) & 0xff;
    msg[totalLenPos + 5] = (total >> 16) & 0xff;
    msg[totalLenPos + 6] = (total >> 8) & 0xff;
    msg[totalLenPos + 7] = total & 0xff;

    // Hand the constructed GRIB2 message to the real public API via /vsimem,
    // exactly as the reference harness maps bytes -> in-memory file -> open.
    const char* fname = "/vsimem/grib_sec3_variant.grib2";
    VSILFILE* fp = VSIFileFromMemBuffer(
        fname, reinterpret_cast<GByte*>(msg.data()),
        static_cast<vsi_l_offset>(msg.size()), FALSE);
    if (fp) {
        VSIFCloseL(fp);
    }

    CPLPushErrorHandler(CPLQuietErrorHandler);

    const char* const allowed[] = { "GRIB", nullptr };
    GDALDatasetH hDS = GDALOpenEx(
        fname, GDAL_OF_RASTER | GDAL_OF_READONLY,
        allowed, nullptr, nullptr);

    if (hDS) {
        // Touch the raster bands to force full read paths (LoadData ->
        // ReadGribData -> ReadGrib2Record -> g2_getfld) on the fixed build.
        int nBands = GDALGetRasterCount(hDS);
        for (int b = 1; b <= nBands && b <= 4; ++b) {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, b);
            if (!hBand) continue;
            int xs = GDALGetRasterBandXSize(hBand);
            int ys = GDALGetRasterBandYSize(hBand);
            if (xs > 0 && ys > 0 && (int64_t)xs * ys < 4096) {
                std::vector<double> buf((size_t)xs * ys);
                GDALRasterIO(hBand, GF_Read, 0, 0, xs, ys,
                             buf.data(), xs, ys, GDT_Float64, 0, 0);
            }
        }
        GDALClose(hDS);
    }

    CPLPopErrorHandler();
    VSIUnlink(fname);
    return 0;
}