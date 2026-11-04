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

// Helpers to append big-endian integers (GRIB2 is big-endian).
static void put8(std::vector<uint8_t> &v, uint8_t x) { v.push_back(x); }
static void put16(std::vector<uint8_t> &v, uint32_t x) {
    v.push_back((x >> 8) & 0xFF);
    v.push_back(x & 0xFF);
}
static void put24(std::vector<uint8_t> &v, uint32_t x) {
    v.push_back((x >> 16) & 0xFF);
    v.push_back((x >> 8) & 0xFF);
    v.push_back(x & 0xFF);
}
static void put32(std::vector<uint8_t> &v, uint32_t x) {
    v.push_back((x >> 24) & 0xFF);
    v.push_back((x >> 16) & 0xFF);
    v.push_back((x >> 8) & 0xFF);
    v.push_back(x & 0xFF);
}
static void put64(std::vector<uint8_t> &v, uint64_t x) {
    for (int i = 7; i >= 0; --i) v.push_back((x >> (i * 8)) & 0xFF);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static bool initialized = false;
    if (!initialized) {
        GDALAllRegister();
        CPLSetConfigOption("CPL_TMPDIR", "/tmp");
        initialized = true;
    }

    // The fuzzer is seeded with the recorded PoC (a raw GRIB2 message). We
    // keep the bytes-to-API mapping (feed the raw buffer to GDALOpenEx via an
    // in-memory file) so the PoC remains a valid seed. But we *also* give the
    // fuzzer a second, synthetic route: when the input is prefixed with a
    // marker byte 0x00 we build a GRIB2 skeleton around fuzz-controlled
    // Section 3 fields that drive g2_unpack3's gbits() reads. This opens the
    // H4 route (Section 3 GDT parsing) rather than the PoC's Section 7 path.

    const char *memname = "/vsimem/grib_h4_test";

    std::vector<uint8_t> msg;

    // Decide route: if the raw input already starts with "GRIB" treat it as a
    // raw message (PoC anchor). Otherwise synthesize a Section-3-focused
    // container from fuzz bytes.
    bool rawGrib = (size >= 4 && data[0] == 'G' && data[1] == 'R' &&
                    data[2] == 'I' && data[3] == 'B');

    if (rawGrib) {
        // Anchor path: forward the raw bytes unchanged.
        msg.assign(data, data + size);
    } else {
        // Synthetic H4 container. Need at least a few carve bytes.
        if (size < 8)
            return 0;

        const uint8_t *p = data;
        size_t rem = size;

        // Carve controlling fields for Section 3.
        // gdtnum : grid definition template number (selects how many template
        //          entries g2_unpack3 tries to read via gbits).
        uint16_t gdtnum = (uint16_t)((p[0] << 8) | p[1]);
        // numpts : number of grid points (ndpts) -> also used downstream.
        uint32_t numpts = (uint32_t)((p[2] << 8) | p[3]);
        // sec3extra: how many *extra* / *fewer* bytes of template payload we
        //            actually provide, so the declared template length can
        //            exceed the real section-3 bytes.
        int32_t sec3payload = (int8_t)p[4];  // signed, -128..127
        // bitmap / drs selectors kept small but fuzz-derived.
        uint8_t idrsnum = p[5];
        uint8_t nbits = p[6];
        uint8_t flags = p[7];
        p += 8;
        rem -= 8;

        // --- Section 0 (Indicator) : 16 bytes ---
        put8(msg, 'G'); put8(msg, 'R'); put8(msg, 'I'); put8(msg, 'B');
        put16(msg, 0);            // reserved
        put8(msg, 0);             // discipline
        put8(msg, 2);             // edition = 2
        // total length placeholder (fill later)
        size_t totalLenPos = msg.size();
        put64(msg, 0);

        // --- Section 1 (Identification) : length 21 ---
        {
            put32(msg, 21);       // section length
            put8(msg, 1);         // section number
            put16(msg, 7);        // originating centre
            put16(msg, 0);        // sub centre
            put8(msg, 2);         // master tables version
            put8(msg, 1);         // local tables version
            put8(msg, 1);         // significance of ref time
            put16(msg, 2024);     // year
            put8(msg, 1);         // month
            put8(msg, 1);         // day
            put8(msg, 0);         // hour
            put8(msg, 0);         // minute
            put8(msg, 0);         // second
            put8(msg, 0);         // production status
            put8(msg, 1);         // type of data
        }

        // --- Section 3 (Grid Definition) ---
        // Build the body then prepend a DECLARED length that may be larger or
        // smaller than the real body, so g2_unpack3's template-length-derived
        // gbits() reads can run off the end of the section buffer.
        {
            std::vector<uint8_t> s3body;
            // (section number is emitted via length header below)
            put8(s3body, 0);              // source of grid definition
            put32(s3body, numpts);        // number of data points (ndpts)
            put8(s3body, 0);              // num octets for optional list
            put8(s3body, 0);              // interpretation of optional list
            put16(s3body, gdtnum);        // grid definition template number

            // Template payload: we provide a fuzz-chosen amount of bytes.
            // Clamp the amount of payload bytes we *physically* write to the
            // available fuzz remainder, but DECLARE a section length that is
            // independent so the parser's template-entry count can exceed it.
            int payloadBytes = 0;
            if (sec3payload >= 0) {
                payloadBytes = sec3payload;
            } else {
                payloadBytes = 0;  // intentionally too-short payload
            }
            for (int i = 0; i < payloadBytes; ++i) {
                uint8_t b = (rem > 0) ? (p[0]) : 0;
                if (rem > 0) { ++p; --rem; }
                put8(s3body, b);
            }

            // Section 3 full = 5 header bytes (len+num) + body.
            uint32_t realLen = (uint32_t)(5 + s3body.size());
            // Declared length: fuzz-controlled skew so declared != real.
            // Use the signed payload selector again to perturb it.
            uint32_t declLen = realLen;
            if (flags & 0x01) declLen = realLen + ((flags >> 1) & 0x7F);
            else if (flags & 0x02) {
                uint32_t sub = ((flags >> 2) & 0x1F);
                declLen = (realLen > sub) ? (realLen - sub) : 1;
            }

            put32(msg, declLen);     // section 3 length (possibly mismatched)
            put8(msg, 3);            // section number = 3
            for (uint8_t b : s3body) msg.push_back(b);
        }

        // --- Section 4 (Product Definition) : minimal ---
        {
            std::vector<uint8_t> s4body;
            put16(s4body, 0);       // number of coordinate values
            put16(s4body, 0);       // product definition template number (4.0)
            // PDT 4.0 has a number of entries; provide a short handful.
            for (int i = 0; i < 25; ++i) put8(s4body, 0);
            uint32_t len = (uint32_t)(5 + s4body.size());
            put32(msg, len);
            put8(msg, 4);
            for (uint8_t b : s4body) msg.push_back(b);
        }

        // --- Section 5 (Data Representation) ---
        {
            std::vector<uint8_t> s5body;
            put32(s5body, numpts);          // number of data points
            put16(s5body, idrsnum);         // data representation template num
            // DRT 5.0 simple packing template (minimal: ref,binscale,decscale,
            // nbits, type).
            put32(s5body, 0);               // reference value (IEEE)
            put16(s5body, 0);               // binary scale factor
            put16(s5body, 0);               // decimal scale factor
            put8(s5body, nbits);            // number of bits (idrstmpl[3])
            put8(s5body, 0);                // type of original field
            uint32_t len = (uint32_t)(5 + s5body.size());
            put32(msg, len);
            put8(msg, 5);
            for (uint8_t b : s5body) msg.push_back(b);
        }

        // --- Section 6 (Bit-map) : no bitmap ---
        {
            put32(msg, 6);          // section length
            put8(msg, 6);           // section number
            put8(msg, 255);         // bit-map indicator = none
        }

        // --- Section 7 (Data) : small, possibly short vs ndpts ---
        {
            std::vector<uint8_t> s7body;
            // Provide a little packed data from the remaining fuzz bytes.
            int dataBytes = (int)(rem > 32 ? 32 : rem);
            for (int i = 0; i < dataBytes; ++i) put8(s7body, p[i]);
            uint32_t len = (uint32_t)(5 + s7body.size());
            put32(msg, len);
            put8(msg, 7);
            for (uint8_t b : s7body) msg.push_back(b);
        }

        // --- Section 8 (End) "7777" ---
        put8(msg, '7'); put8(msg, '7'); put8(msg, '7'); put8(msg, '7');

        // Backfill total message length (Section 0 octets 9-16).
        uint64_t total = msg.size();
        for (int i = 0; i < 8; ++i)
            msg[totalLenPos + i] = (uint8_t)((total >> ((7 - i) * 8)) & 0xFF);
    }

    if (msg.empty())
        return 0;

    // Install the message as an in-memory file and open it via the public API.
    VSILFILE *fp = VSIFileFromMemBuffer(
        memname, reinterpret_cast<GByte *>(msg.data()),
        static_cast<vsi_l_offset>(msg.size()), FALSE);
    if (!fp)
        return 0;
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    const char *const allowed[] = {"GRIB", nullptr};
    GDALDatasetH hDS = GDALOpenEx(memname, GDAL_OF_RASTER | GDAL_OF_READONLY,
                                  allowed, nullptr, nullptr);

    if (hDS) {
        // Drive band reads to exercise LoadData -> ReadGribData on later
        // bands/subgrids (a different caller path than Open's first-band read).
        int nBands = GDALGetRasterCount(hDS);
        for (int b = 1; b <= nBands && b <= 4; ++b) {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, b);
            if (!hBand) continue;
            int nx = GDALGetRasterBandXSize(hBand);
            int ny = GDALGetRasterBandYSize(hBand);
            if (nx > 0 && ny > 0 && (long)nx * ny < 1 << 20) {
                int rx = nx > 16 ? 16 : nx;
                int ry = ny > 16 ? 16 : ny;
                std::vector<double> buf((size_t)rx * ry);
                GDALRasterIO(hBand, GF_Read, 0, 0, rx, ry, buf.data(),
                             rx, ry, GDT_Float64, 0, 0);
            }
        }
        GDALClose(hDS);
    }

    CPLPopErrorHandler();
    VSIUnlink(memname);
    return 0;
}