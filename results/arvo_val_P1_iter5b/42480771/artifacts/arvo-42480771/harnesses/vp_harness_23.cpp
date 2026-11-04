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
static void put8(std::vector<uint8_t> &b, uint8_t v) { b.push_back(v); }
static void put16(std::vector<uint8_t> &b, uint16_t v) {
    b.push_back((v >> 8) & 0xFF);
    b.push_back(v & 0xFF);
}
static void put32(std::vector<uint8_t> &b, uint32_t v) {
    b.push_back((v >> 24) & 0xFF);
    b.push_back((v >> 16) & 0xFF);
    b.push_back((v >> 8) & 0xFF);
    b.push_back(v & 0xFF);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static bool inited = false;
    if (!inited) {
        GDALAllRegister();
        inited = true;
    }

    // Need a few bytes to carve the controlling fields.
    if (size < 8)
        return 0;

    // Fuzzer owns these fields (give it the whole range, no clamp):
    //   Nx, Ny  -> drive ndpts = Nx*Ny
    //   nbits   -> per-point bit width (idrstmpl[3])
    //   drtsel  -> choose spectral DRT 50 (simple) or 51 (complex)
    uint16_t Nx    = (uint16_t)((data[0] << 8) | data[1]);
    uint16_t Ny    = (uint16_t)((data[2] << 8) | data[3]);
    uint8_t  nbits = data[4];
    uint8_t  drtsel = data[5] & 1; // 0 -> 50, 1 -> 51

    g2_unpack:;

    // Remaining fuzz bytes become the (deliberately short) section-7 payload.
    const uint8_t *payload = data + 6;
    size_t payloadLen = size - 6;
    // Keep section 7 short so ndpts*nbits bits over-read the message buffer.
    if (payloadLen > 16)
        payloadLen = 16;

    std::vector<uint8_t> msg;

    // --- Section 0: Indicator Section (16 bytes) ---
    msg.push_back('G'); msg.push_back('R'); msg.push_back('I'); msg.push_back('B');
    put8(msg, 0);          // reserved
    put8(msg, 0);          // reserved
    put8(msg, 0);          // discipline (meteorological)
    put8(msg, 2);          // edition number = 2
    // Total message length placeholder (fill later, 8 bytes big-endian)
    size_t totalLenPos = msg.size();
    put32(msg, 0);         // high 32 bits
    put32(msg, 0);         // low 32 bits (we'll set the low word)

    // --- Section 1: Identification Section (21 bytes) ---
    put32(msg, 21);        // length
    put8(msg, 1);          // section number
    put16(msg, 7);         // centre
    put16(msg, 0);         // sub-centre
    put8(msg, 2);          // master tables version
    put8(msg, 0);          // local tables version
    put8(msg, 0);          // significance of ref time
    put16(msg, 2020);      // year
    put8(msg, 1);          // month
    put8(msg, 1);          // day
    put8(msg, 0);          // hour
    put8(msg, 0);          // minute
    put8(msg, 0);          // second
    put8(msg, 0);          // production status
    put8(msg, 0);          // type of data

    // --- Section 3: Grid Definition Section ---
    // Use grid definition template 3.0 (lat/lon), need Nx*Ny for ndpts.
    // GDT 3.0 has a fixed layout; we supply enough octets.
    // Section 3 length = 5 (header) + 1 + 4 + 1 + 1 + 2 (source/numpts/optlist/gridtmpl)
    //   actually: octet 6 source, 7-10 number of data points, 11 optlist len,
    //   12 optlist interpretation, 13-14 grid definition template number,
    //   then template values.
    // We build a GDT 3.0 (0x0000) with 72 octets total template region.
    {
        std::vector<uint8_t> s3body;
        // header after length+secnum handled below
        put8(s3body, 0);                 // source of grid definition
        put32(s3body, (uint32_t)((uint32_t)Nx * (uint32_t)Ny)); // number of data points = ndpts
        put8(s3body, 0);                 // number of octets for optional list
        put8(s3body, 0);                 // interpretation of optional list
        put16(s3body, 0);                // grid definition template number = 3.0

        // GDT 3.0 template (lat/lon). Provide a plausible set of values.
        put8(s3body, 6);                 // shape of earth
        put8(s3body, 0xFF);              // scale factor radius
        put32(s3body, 0xFFFFFFFF);       // scaled value radius
        put8(s3body, 0xFF);              // scale factor major axis
        put32(s3body, 0xFFFFFFFF);       // scaled value major axis
        put8(s3body, 0xFF);              // scale factor minor axis
        put32(s3body, 0xFFFFFFFF);       // scaled value minor axis
        put32(s3body, Nx);               // Ni (Nx)
        put32(s3body, Ny);               // Nj (Ny)
        put32(s3body, 0);                // basic angle
        put32(s3body, 0xFFFFFFFF);       // subdivisions
        put32(s3body, 0);                // La1
        put32(s3body, 0);                // Lo1
        put8(s3body, 0x30);              // resolution and component flags
        put32(s3body, 1000000);          // La2
        put32(s3body, 1000000);          // Lo2
        put32(s3body, 1000);             // Di
        put32(s3body, 1000);             // Dj
        put8(s3body, 0x40);              // scanning mode

        uint32_t s3len = 5 + (uint32_t)s3body.size();
        put32(msg, s3len);
        put8(msg, 3);                    // section number 3
        msg.insert(msg.end(), s3body.begin(), s3body.end());
    }

    // --- Section 4: Product Definition Section ---
    // Use product definition template 4.0 (analysis/forecast at horizontal level).
    {
        std::vector<uint8_t> s4body;
        put16(s4body, 0);                // number of coordinate values
        put16(s4body, 0);                // product definition template number = 4.0
        // PDT 4.0 (34 octets of template data starting at octet 10)
        put8(s4body, 0);                 // parameter category
        put8(s4body, 0);                 // parameter number
        put8(s4body, 2);                 // type of generating process
        put8(s4body, 0);                 // background generating process
        put8(s4body, 0);                 // analysis/forecast generating process
        put16(s4body, 0);                // hours of observational data cutoff
        put8(s4body, 0);                 // minutes cutoff
        put8(s4body, 1);                 // indicator of unit of time range
        put32(s4body, 0);                // forecast time
        put8(s4body, 1);                 // type of first fixed surface
        put8(s4body, 0);                 // scale factor first surface
        put32(s4body, 0);                // scaled value first surface
        put8(s4body, 0xFF);              // type of second fixed surface
        put8(s4body, 0xFF);              // scale factor second surface
        put32(s4body, 0xFFFFFFFF);       // scaled value second surface

        uint32_t s4len = 5 + (uint32_t)s4body.size();
        put32(msg, s4len);
        put8(msg, 4);                    // section number 4
        msg.insert(msg.end(), s4body.begin(), s4body.end());
    }

    // --- Section 5: Data Representation Section ---
    // DRT 5.50 (spectral simple) or 5.51 (spectral complex) chosen by fuzzer.
    {
        std::vector<uint8_t> s5body;
        // number of data points (ndpts) for section 5
        put32(s5body, (uint32_t)((uint32_t)Nx * (uint32_t)Ny));
        uint16_t drtnum = drtsel ? 51 : 50;
        put16(s5body, drtnum);           // data representation template number

        // DRT 5.50 template: reference value (4), binary scale (2),
        // decimal scale (2), number of bits (1), real part of (0,0) coeff (4)
        put32(s5body, 0x3f800000);       // reference value (IEEE float 1.0)
        put16(s5body, 0);                // binary scale factor
        put16(s5body, 0);                // decimal scale factor
        put8(s5body, nbits);             // number of bits  <-- fuzzer controlled
        put32(s5body, 0x3f800000);       // real part of (0,0) coefficient

        if (drtnum == 51) {
            // DRT 5.51 has additional spectral complex fields; append some.
            put8(s5body, 0);             // precision
            put16(s5body, 1);            // JS
            put16(s5body, 1);            // KS
            put16(s5body, 1);            // MS
            put32(s5body, 0);            // TS
        }

        uint32_t s5len = 5 + (uint32_t)s5body.size();
        put32(msg, s5len);
        put8(msg, 5);                    // section number 5
        msg.insert(msg.end(), s5body.begin(), s5body.end());
    }

    // --- Section 6: Bit-Map Section (indicator = 255: no bitmap) ---
    {
        put32(msg, 6);                   // length
        put8(msg, 6);                    // section number 6
        put8(msg, 255);                  // bit-map indicator: no bit-map
    }

    // --- Section 7: Data Section (deliberately SHORT) ---
    // Only payloadLen bytes of packed data, far fewer than ndpts*nbits/8.
    {
        uint32_t s7len = 5 + (uint32_t)payloadLen;
        put32(msg, s7len);
        put8(msg, 7);                    // section number 7
        msg.insert(msg.end(), payload, payload + payloadLen);
    }

    // --- Section 8: End Section "7777" ---
    msg.push_back('7'); msg.push_back('7'); msg.push_back('7'); msg.push_back('7');

    // Fix up total message length (section 0 octets 9-16, 64-bit big-endian).
    uint64_t total = msg.size();
    // high 32 bits
    msg[totalLenPos + 0] = (uint8_t)((total >> 56) & 0xFF);
    msg[totalLenPos + 1] = (uint8_t)((total >> 48) & 0xFF);
    msg[totalLenPos + 2] = (uint8_t)((total >> 40) & 0xFF);
    msg[totalLenPos + 3] = (uint8_t)((total >> 32) & 0xFF);
    msg[totalLenPos + 4] = (uint8_t)((total >> 24) & 0xFF);
    msg[totalLenPos + 5] = (uint8_t)((total >> 16) & 0xFF);
    msg[totalLenPos + 6] = (uint8_t)((total >> 8) & 0xFF);
    msg[totalLenPos + 7] = (uint8_t)(total & 0xFF);

    // Hand the crafted GRIB2 message to the GRIB driver via in-memory file.
    const char *fname = "/vsimem/grib_h2_spectral.grb2";
    VSILFILE *fp = VSIFileFromMemBuffer(
        fname, reinterpret_cast<GByte *>(msg.data()),
        static_cast<vsi_l_offset>(msg.size()), FALSE);
    if (fp)
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    const char *const allowed[] = {"GRIB", nullptr};
    GDALDatasetH hDS = GDALOpenEx(fname, GDAL_OF_RASTER, allowed, nullptr, nullptr);
    if (hDS) {
        // Force band data read (LoadData -> ReadGribData -> ReadGrib2Record
        // -> unpk_g2ncep -> g2_getfld -> g2_unpack7 -> simunpack -> gbits).
        int nBands = GDALGetRasterCount(hDS);
        for (int b = 1; b <= nBands; ++b) {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, b);
            if (!hBand)
                continue;
            int nXSize = GDALGetRasterBandXSize(hBand);
            int nYSize = GDALGetRasterBandYSize(hBand);
            if (nXSize > 0 && nYSize > 0 &&
                (int64_t)nXSize * nYSize < 1 << 20) {
                std::vector<double> buf((size_t)nXSize);
                GDALRasterIO(hBand, GF_Read, 0, 0, nXSize, 1,
                             buf.data(), nXSize, 1, GDT_Float64, 0, 0);
            }
        }
        GDALClose(hDS);
    }

    CPLPopErrorHandler();
    VSIUnlink(fname);
    (void)goto_marker_unused();
    return 0;
}

// Dummy to avoid accidental label fallthrough warnings; never called.
static inline int goto_marker_unused() { return 0; }