#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_error.h"
#include "cpl_vsi.h"

static void put_u16(unsigned char *p, uint16_t v) {
    p[0] = (unsigned char)((v >> 8) & 0xFF);
    p[1] = (unsigned char)(v & 0xFF);
}
static void put_u32(unsigned char *p, uint32_t v) {
    p[0] = (unsigned char)((v >> 24) & 0xFF);
    p[1] = (unsigned char)((v >> 16) & 0xFF);
    p[2] = (unsigned char)((v >> 8) & 0xFF);
    p[3] = (unsigned char)(v & 0xFF);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static bool inited = false;
    if (!inited) {
        GDALAllRegister();
        CPLSetConfigOption("CPL_TMPDIR", "/vsimem/");
        inited = true;
    }

    // Carve controlling fields:
    //   pdtnum  : Product Definition Template number (section 4 octets 8-9)
    //   numCoord: number of coordinate values after template
    //   sec4Len : actual byte length declared for section 4 (we keep it short)
    //   Nx, Ny  : grid point count (section 3)
    if (size < 8)
        return 0;

    uint16_t pdtnum   = (uint16_t)((data[0] << 8) | data[1]);
    uint16_t numCoord = (uint16_t)((data[2] << 8) | data[3]);
    uint16_t Nx       = (uint16_t)((data[4] << 8) | data[5]);
    uint16_t Ny       = (uint16_t)((data[6] << 8) | data[7]);

    // Fuzzer controls how much of section 4 body is actually present
    // (the "truncated PDT" condition): take it from the remaining bytes.
    size_t extra = size - 8;

    // ---- Build a GRIB2 message in memory ----
    // Section 0 : 16 bytes
    // Section 1 : 21 bytes (minimal identification)
    // Section 3 : grid definition, template 3.0 (lat/lon) with Nx/Ny
    // Section 4 : product definition - truncated / short, declared PDT
    // Section 5,6,7 : present but minimal (may not be reached before crash)
    // Section 8 : "7777"

    unsigned char msg[4096];
    size_t pos = 0;

    // Section 0
    memcpy(msg + pos, "GRIB", 4); pos += 4;
    msg[pos++] = 0;      // reserved
    msg[pos++] = 0;      // reserved
    msg[pos++] = 0;      // discipline
    msg[pos++] = 2;      // edition 2
    size_t totalLenPos = pos;
    put_u32(msg + pos, 0); pos += 8;  // 8-byte total length placeholder (hi 4 zero)

    // Section 1 (Identification) - length 21
    {
        unsigned char *s = msg + pos;
        put_u32(s, 21);          // length
        s[4] = 1;                // section number
        put_u16(s + 5, 7);       // centre
        put_u16(s + 7, 0);       // subcentre
        s[9]  = 2;               // master tables version
        s[10] = 0;               // local tables version
        s[11] = 0;               // significance of ref time
        put_u16(s + 12, 2020);   // year
        s[14] = 1;               // month
        s[15] = 1;               // day
        s[16] = 0;               // hour
        s[17] = 0;               // minute
        s[18] = 0;               // second
        s[19] = 0;               // production status
        s[20] = 1;               // type of data
        pos += 21;
    }

    // Section 3 (Grid Definition) - template 3.0 lat/lon, length 72
    {
        unsigned char *s = msg + pos;
        const uint32_t s3len = 72;
        memset(s, 0, s3len);
        put_u32(s, s3len);           // length
        s[4] = 3;                    // section number
        s[5] = 0;                    // source of grid def
        put_u32(s + 6, (uint32_t)((uint32_t)Nx * (uint32_t)Ny)); // number of data points
        s[10] = 0;                   // octets for optional list
        s[11] = 0;                   // interpretation
        put_u16(s + 12, 0);          // grid definition template number = 0
        // template 3.0 fields (octet 15..)
        s[14] = 6;                   // shape of earth
        // Nx at octets 31-34, Ny at octets 35-38 (0-based 30..33, 34..37)
        put_u32(s + 30, Nx);
        put_u32(s + 34, Ny);
        pos += s3len;
    }

    // Section 4 (Product Definition) - TRUNCATED on purpose.
    // We declare a section length that may be short relative to what the
    // PDT template (pdtnum) requires, so g2_unpack4's gbits reads past
    // the available section-4 bytes.
    {
        unsigned char *s = msg + pos;
        // Body bytes we actually supply after the 9-byte header
        size_t body = extra;
        if (body > 1024) body = 1024;
        uint32_t s4len = (uint32_t)(9 + body);
        memset(s, 0, 9 + body);
        put_u32(s, s4len);           // length (fuzz-influenced via body size)
        s[4] = 4;                    // section number
        put_u16(s + 5, numCoord);    // number of coordinate values after template
        put_u16(s + 7, pdtnum);      // product definition template number (fuzzed)
        // Splice fuzz payload into the (short) PDT body
        for (size_t i = 0; i < body; ++i)
            s[9 + i] = data[8 + i];
        pos += 9 + body;
    }

    // Section 5 (Data Representation) - template 5.0 simple packing, length 21
    {
        unsigned char *s = msg + pos;
        const uint32_t s5len = 21;
        memset(s, 0, s5len);
        put_u32(s, s5len);           // length
        s[4] = 5;                    // section number
        put_u32(s + 5, (uint32_t)((uint32_t)Nx * (uint32_t)Ny)); // ndpts
        put_u16(s + 9, 0);           // DRT number = 0 (simple)
        // 5.0 template: ref value(4), binary scale(2), decimal scale(2),
        //               nbits(1), type(1)
        put_u32(s + 11, 0);          // reference value
        put_u16(s + 15, 0);          // binary scale factor
        put_u16(s + 17, 0);          // decimal scale factor
        s[19] = 8;                   // number of bits per value
        s[20] = 0;                   // type of original field values
        pos += s5len;
    }

    // Section 6 (Bit-Map) - no bitmap, length 6
    {
        unsigned char *s = msg + pos;
        put_u32(s, 6);
        s[4] = 6;                    // section number
        s[5] = 255;                  // no bitmap
        pos += 6;
    }

    // Section 7 (Data) - deliberately short, length 5 + 0 data
    {
        unsigned char *s = msg + pos;
        put_u32(s, 5);
        s[4] = 7;                    // section number
        pos += 5;
    }

    // Section 8 (End)
    memcpy(msg + pos, "7777", 4); pos += 4;

    // Patch total message length (low 4 bytes of the 8-byte field)
    put_u32(msg + totalLenPos + 4, (uint32_t)pos);

    // ---- Feed to GDAL GRIB driver ----
    const char *fname = "/vsimem/g2_unpack4_fuzz.grib2";
    VSILFILE *fp = VSIFileFromMemBuffer(
        fname, reinterpret_cast<GByte *>(msg), (vsi_l_offset)pos, FALSE);
    if (fp == nullptr)
        return 0;
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    const char *allowed[] = {"GRIB", nullptr};
    GDALDatasetH hDS = GDALOpenEx(fname, GDAL_OF_RASTER, allowed,
                                  nullptr, nullptr);
    if (hDS != nullptr) {
        GDALClose(hDS);
    }

    CPLPopErrorHandler();
    VSIUnlink(fname);
    return 0;
}