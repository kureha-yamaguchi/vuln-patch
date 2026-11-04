#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_error.h"
#include "cpl_vsi.h"

// Helpers to push big-endian integers into a growing buffer.
static void put8(std::vector<uint8_t>& b, uint8_t v) { b.push_back(v); }
static void put16(std::vector<uint8_t>& b, uint32_t v) {
    b.push_back((v >> 8) & 0xFF);
    b.push_back(v & 0xFF);
}
static void put32(std::vector<uint8_t>& b, uint32_t v) {
    b.push_back((v >> 24) & 0xFF);
    b.push_back((v >> 16) & 0xFF);
    b.push_back((v >> 8) & 0xFF);
    b.push_back(v & 0xFF);
}

#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // One-time GDAL init.
    static bool inited = false;
    if (!inited) {
        GDALAllRegister();
        CPLSetConfigOption("CPL_TMPDIR", "/tmp");
        inited = true;
    }

    // Need some bytes to carve controlling fields.
    if (size < 24)
        return 0;

    // Carve the controlling fields (unclamped) from the fuzz input.
    // ndpts derives from Nx*Ny in section 3.
    uint16_t Nx       = (uint16_t)((data[0] << 8) | data[1]);
    uint16_t Ny       = (uint16_t)((data[2] << 8) | data[3]);
    // DRS template 5.2/5.3 complex packing fields:
    uint8_t  drtSel   = data[4];                  // choose DRT 2 or 3
    uint8_t  nbits    = data[5];                  // reference bit width (idrstmpl[3])
    uint16_t ngroups  = (uint16_t)((data[6] << 8) | data[7]);  // number of groups
    uint8_t  grpWidth = data[8];                  // bits for group widths
    uint8_t  grpLenBits = data[9];                // bits for group lengths
    uint8_t  spatialOrder = data[10];             // spatial diff order (DRT 5.3)

    uint32_t ndpts = (uint32_t)Nx * (uint32_t)Ny;

    const uint8_t idrsnum = (drtSel & 1) ? 3 : 2; // 5.2 or 5.3 complex packing

    // ------------------------------------------------------------------
    // Build a GRIB2 message by hand so the driver takes the complex
    // packing branch of g2_unpack7 -> comunpack -> gbits.
    // ------------------------------------------------------------------
    std::vector<uint8_t> msg;

    // Section 0 (Indicator Section) - 16 bytes. Fill message length later.
    put8(msg, 'G'); put8(msg, 'R'); put8(msg, 'I'); put8(msg, 'B');
    put16(msg, 0);        // reserved
    put8(msg, 0);         // discipline (meteorological)
    put8(msg, 2);         // GRIB edition 2
    size_t totalLenPos = msg.size();
    put32(msg, 0);        // total length high 32 (we emit 64-bit)
    put32(msg, 0);        // total length low 32 (patched below)

    // Section 1 (Identification Section)
    {
        size_t s1 = msg.size();
        put32(msg, 0);    // length (patched)
        put8(msg, 1);     // section number
        put16(msg, 7);    // originating centre
        put16(msg, 0);    // sub-centre
        put8(msg, 2);     // master table version
        put8(msg, 0);     // local table version
        put8(msg, 1);     // significance of ref time
        put16(msg, 2020); // year
        put8(msg, 1); put8(msg, 1);   // month, day
        put8(msg, 0); put8(msg, 0); put8(msg, 0); // hr min sec
        put8(msg, 0);     // production status
        put8(msg, 1);     // type of data
        uint32_t len = (uint32_t)(msg.size() - s1);
        msg[s1]   = (len >> 24) & 0xFF;
        msg[s1+1] = (len >> 16) & 0xFF;
        msg[s1+2] = (len >> 8) & 0xFF;
        msg[s1+3] = len & 0xFF;
    }

    // Section 3 (Grid Definition Section) - lat/lon grid template 3.0.
    {
        size_t s3 = msg.size();
        put32(msg, 0);    // length (patched)
        put8(msg, 3);     // section number
        put8(msg, 0);     // source of grid def
        put32(msg, ndpts);// number of data points
        put8(msg, 0);     // num octets for optional list
        put8(msg, 0);     // interpretation of list
        put16(msg, 0);    // grid definition template number 3.0
        // Template 3.0 (lat/lon) fields.
        put8(msg, 6);     // shape of earth
        put8(msg, 0xFF); put32(msg, 0xFFFFFFFF); // scale/value radius
        put8(msg, 0xFF); put32(msg, 0xFFFFFFFF); // major axis
        put8(msg, 0xFF); put32(msg, 0xFFFFFFFF); // minor axis
        put32(msg, Nx);   // Ni
        put32(msg, Ny);   // Nj
        put32(msg, 0);    // basic angle
        put32(msg, 0xFFFFFFFF); // subdivisions
        put32(msg, 0);    // La1
        put32(msg, 0);    // Lo1
        put8(msg, 0x30);  // resolution/component flags
        put32(msg, 1000); // La2
        put32(msg, 1000); // Lo2
        put32(msg, 1);    // Di
        put32(msg, 1);    // Dj
        put8(msg, 0x40);  // scanning mode
        uint32_t len = (uint32_t)(msg.size() - s3);
        msg[s3]   = (len >> 24) & 0xFF;
        msg[s3+1] = (len >> 16) & 0xFF;
        msg[s3+2] = (len >> 8) & 0xFF;
        msg[s3+3] = len & 0xFF;
    }

    // Section 4 (Product Definition Section) - template 4.0.
    {
        size_t s4 = msg.size();
        put32(msg, 0);    // length (patched)
        put8(msg, 4);     // section number
        put16(msg, 0);    // num coordinate values
        put16(msg, 0);    // product definition template number 4.0
        // Template 4.0 (minimal, 25 octets)
        put8(msg, 0);     // parameter category
        put8(msg, 0);     // parameter number
        put8(msg, 2);     // generating process type
        put8(msg, 0);     // background process
        put8(msg, 0);     // analysis/forecast gen process
        put16(msg, 0);    // hours of obs cutoff
        put8(msg, 0);     // minutes of obs cutoff
        put8(msg, 1);     // indicator of unit of time range
        put32(msg, 0);    // forecast time
        put8(msg, 1);     // type of first fixed surface
        put8(msg, 0);     // scale factor of first surface
        put32(msg, 0);    // scaled value of first surface
        put8(msg, 0xFF);  // type of second fixed surface
        put8(msg, 0xFF);  // scale factor of second surface
        put32(msg, 0xFFFFFFFF); // scaled value of second surface
        uint32_t len = (uint32_t)(msg.size() - s4);
        msg[s4]   = (len >> 24) & 0xFF;
        msg[s4+1] = (len >> 16) & 0xFF;
        msg[s4+2] = (len >> 8) & 0xFF;
        msg[s4+3] = len & 0xFF;
    }

    // Section 5 (Data Representation Section) - complex packing (5.2 or 5.3).
    {
        size_t s5 = msg.size();
        put32(msg, 0);    // length (patched)
        put8(msg, 5);     // section number
        put32(msg, ndpts);// number of data points
        put16(msg, idrsnum); // data representation template number 5.2 / 5.3
        // DRT 5.2 / 5.3 complex packing template fields.
        put32(msg, 0);            // reference value (IEEE float bits)
        put16(msg, 0);            // binary scale factor
        put16(msg, 0);            // decimal scale factor
        put8(msg, nbits);         // idrstmpl[3]: number of bits per value
        put8(msg, 0);             // type of original field values
        put8(msg, 1);             // group splitting method
        put8(msg, 0);             // missing value management
        put32(msg, 0);            // primary missing value substitute
        put32(msg, 0);            // secondary missing value substitute
        put32(msg, ngroups);      // NG number of groups of data values
        put8(msg, 0);             // reference for group widths
        put8(msg, grpWidth);      // number of bits for group widths
        put32(msg, 0);            // reference for group lengths
        put8(msg, 1);             // length increment for group lengths
        put32(msg, ndpts);        // true length of last group
        put8(msg, grpLenBits);    // number of bits for scaled group lengths
        if (idrsnum == 3) {
            // extra spatial differencing fields for DRT 5.3
            put8(msg, (spatialOrder % 3) + 1); // order of spatial differencing
            put8(msg, 2);                       // num octets for extra descriptors
        }
        uint32_t len = (uint32_t)(msg.size() - s5);
        msg[s5]   = (len >> 24) & 0xFF;
        msg[s5+1] = (len >> 16) & 0xFF;
        msg[s5+2] = (len >> 8) & 0xFF;
        msg[s5+3] = len & 0xFF;
    }

    // Section 6 (Bit-Map Section) - no bitmap.
    {
        size_t s6 = msg.size();
        put32(msg, 0);    // length (patched)
        put8(msg, 6);     // section number
        put8(msg, 255);   // no bitmap
        uint32_t len = (uint32_t)(msg.size() - s6);
        msg[s6]   = (len >> 24) & 0xFF;
        msg[s6+1] = (len >> 16) & 0xFF;
        msg[s6+2] = (len >> 8) & 0xFF;
        msg[s6+3] = len & 0xFF;
    }

    // Section 7 (Data Section) - deliberately SHORT relative to ndpts/nbits,
    // using the remaining fuzz bytes as packed payload. This is what makes
    // comunpack / gbits walk past the buffer.
    {
        size_t s7 = msg.size();
        put32(msg, 0);    // length (patched)
        put8(msg, 7);     // section number
        // Append the remaining fuzz bytes (small) as packed data.
        size_t payloadOff = 24;
        if (payloadOff < size) {
            // Keep it short on purpose; cap to a small window.
            size_t avail = size - payloadOff;
            if (avail > 64) avail = 64;
            for (size_t i = 0; i < avail; i++)
                put8(msg, data[payloadOff + i]);
        }
        uint32_t len = (uint32_t)(msg.size() - s7);
        msg[s7]   = (len >> 24) & 0xFF;
        msg[s7+1] = (len >> 16) & 0xFF;
        msg[s7+2] = (len >> 8) & 0xFF;
        msg[s7+3] = len & 0xFF;
    }

    // Section 8 (End Section)
    put8(msg, '7'); put8(msg, '7'); put8(msg, '7'); put8(msg, '7');

    // Patch total message length (64-bit field; use low 32 bits).
    uint32_t total = (uint32_t)msg.size();
    msg[totalLenPos]   = 0;
    msg[totalLenPos+1] = 0;
    msg[totalLenPos+2] = 0;
    msg[totalLenPos+3] = 0;
    msg[totalLenPos+4] = (total >> 24) & 0xFF;
    msg[totalLenPos+5] = (total >> 16) & 0xFF;
    msg[totalLenPos+6] = (total >> 8) & 0xFF;
    msg[totalLenPos+7] = total & 0xFF;

    // Hand the synthesized GRIB2 message to the GRIB driver in-memory.
    const char *fname = "/vsimem/comunpack_test.grib2";
    VSILFILE *fp = VSIFileFromMemBuffer(
        fname, reinterpret_cast<GByte*>(msg.data()), msg.size(), FALSE);
    if (fp)
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    const char *const drivers[] = { "GRIB", nullptr };
    GDALDatasetH hDS = GDALOpenEx(
        fname, GDAL_OF_RASTER | GDAL_OF_READONLY,
        drivers, nullptr, nullptr);

    if (hDS)
        GDALClose(hDS);

    CPLPopErrorHandler();

    VSIUnlink(fname);
    return 0;
}