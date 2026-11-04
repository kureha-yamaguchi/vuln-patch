#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_error.h"
#include "cpl_vsi.h"

// H2: comunpack (DRT 5.2 / 5.3 complex packing).
//
// Route: GDALOpenEx on an in-memory GRIB2 file whose Section 5 declares
// idrsnum=2 or 3 (complex packing). The decode chain
//   GRIBDataset::Open -> ReadGribData -> ReadGrib2Record -> unpk_g2ncep
//   -> g2_getfld -> g2_unpack7 -> comunpack -> gbits
// walks packed data at cpack+ipos for ndpts values using template-derived
// bit widths and group counts, without validating Section 7 length or the
// allocated c_ipack buffer. We build a minimal GRIB2 skeleton here with the
// fixed header/section framing that forces the complex-packing branch, and
// splice fuzz bytes into the controlling fields (ndpts from Section 3, the
// DRS template entries from Section 5, Section 7 length/data).
//
// The GRIB container is produced in-memory; the fuzzer owns the dangerous
// numeric fields directly so it does not have to rediscover the dialect.

static const char *kMemName = "/vsimem/grib_h2_test";

static void put_u16(unsigned char *p, uint16_t v) {
    p[0] = (unsigned char)((v >> 8) & 0xff);
    p[1] = (unsigned char)(v & 0xff);
}
static void put_u32(unsigned char *p, uint32_t v) {
    p[0] = (unsigned char)((v >> 24) & 0xff);
    p[1] = (unsigned char)((v >> 16) & 0xff);
    p[2] = (unsigned char)((v >> 8) & 0xff);
    p[3] = (unsigned char)(v & 0xff);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static bool initialized = false;
    if (!initialized) {
        GDALAllRegister();
        CPLSetConfigOption("CPL_TMPDIR", "/tmp");
        initialized = true;
    }

    // Carve controlling fields from the front of the fuzz input.
    // Minimum bytes needed for our carved header fields.
    if (size < 16) return 0;

    size_t off = 0;
    auto take8 = [&](uint8_t def) -> uint8_t {
        if (off < size) return data[off++];
        return def;
    };
    auto take16 = [&](uint16_t def) -> uint16_t {
        if (off + 1 < size) {
            uint16_t v = (uint16_t)((data[off] << 8) | data[off + 1]);
            off += 2;
            return v;
        }
        return def;
    };
    auto take32 = [&](uint32_t def) -> uint32_t {
        if (off + 3 < size) {
            uint32_t v = ((uint32_t)data[off] << 24) |
                         ((uint32_t)data[off + 1] << 16) |
                         ((uint32_t)data[off + 2] << 8) |
                         ((uint32_t)data[off + 3]);
            off += 4;
            return v;
        }
        return def;
    };

    // --- controlling values, given the whole range (no clamping) ---
    // idrsnum: 2 or 3 (complex / complex-spatial). Let the fuzzer pick.
    uint8_t idrsnum_sel = take8(2);
    uint16_t idrsnum = (idrsnum_sel & 1) ? 3 : 2;

    // ndpts (number of grid points) stored in Section 3 as nx*ny; we use
    // the Section 3 "number of data points" (octets 7-10) directly.
    uint32_t ndpts = take32(0x00010000);

    // DRS template 5.2/5.3 fields that drive comunpack/gbits:
    //   idrstmpl[0] reference value (4 bytes)
    //   idrstmpl[1] binary scale factor (2 bytes)
    //   idrstmpl[2] decimal scale factor (2 bytes)
    //   idrstmpl[3] number of bits (nbits) (1 byte)
    //   idrstmpl[4] type of original field values (1 byte)
    //   idrstmpl[5] group splitting method
    //   idrstmpl[6] missing value management
    //   idrstmpl[7] primary missing value (4 bytes)
    //   idrstmpl[8] secondary missing value (4 bytes)
    //   idrstmpl[9] NG number of groups
    //   idrstmpl[10] ref for group widths
    //   idrstmpl[11] nbits for group widths
    //   idrstmpl[12] ref for group lengths (4 bytes)
    //   idrstmpl[13] length increment for group lengths
    //   idrstmpl[14] true length of last group (4 bytes)
    //   idrstmpl[15] nbits for scaled group lengths
    //   (for 5.3 two more octets: spatial diff order, extra descriptors)
    uint32_t refval = take32(0);
    uint16_t binscale = take16(0);
    uint16_t decscale = take16(0);
    uint8_t nbits = take8(16);          // bits per value / group ref
    uint8_t origtype = take8(0);
    uint8_t splitmethod = take8(1);
    uint8_t missmgmt = take8(0);
    uint32_t NG = take32(1);            // number of groups
    uint8_t refgw = take8(0);
    uint8_t nbits_gw = take8(8);        // group width nbits
    uint32_t refgl = take32(0);
    uint8_t glinc = take8(1);
    uint32_t lastgl = take32(0);
    uint8_t nbits_gl = take8(8);        // scaled group length nbits

    // Section 7 payload length: short on purpose. Let fuzzer pick remainder.
    const uint8_t *payload = data + off;
    size_t payloadLen = (off < size) ? (size - off) : 0;
    if (payloadLen > 64) payloadLen = 64;  // keep short to trigger overrun

    // ---- Build the GRIB2 message in a buffer ----
    // Sections:
    //   Section 0: "GRIB" + reserved(2) + discipline(1) + edition(1=2) + totalLen(8)  = 16
    //   Section 1 (Identification): length(4)+secnum(1=1)+... = 21 bytes typical
    //   Section 3 (Grid definition): with GDT 3.0 (lat/lon)
    //   Section 4 (PDS): minimal, PDT 4.0
    //   Section 5 (DRS): idrsnum complex packing template
    //   Section 6 (Bitmap): no bitmap (indicator 255)
    //   Section 7 (Data): short payload
    //   Section 8: "7777"

    unsigned char msg[1024];
    memset(msg, 0, sizeof(msg));
    size_t p = 0;

    // --- Section 0 ---
    msg[p++] = 'G'; msg[p++] = 'R'; msg[p++] = 'I'; msg[p++] = 'B';
    msg[p++] = 0; msg[p++] = 0;   // reserved
    msg[p++] = 0;                 // discipline
    msg[p++] = 2;                 // edition 2
    size_t totalLenPos = p;
    for (int i = 0; i < 8; i++) msg[p++] = 0;  // total length (fill later)

    // --- Section 1 (Identification) : 21 octets ---
    {
        size_t s = p;
        put_u32(&msg[p], 21); p += 4;  // length
        msg[p++] = 1;                  // section number
        put_u16(&msg[p], 7); p += 2;   // originating centre
        put_u16(&msg[p], 0); p += 2;   // sub-centre
        msg[p++] = 2;                  // master tables version
        msg[p++] = 0;                  // local tables version
        msg[p++] = 1;                  // significance of ref time
        put_u16(&msg[p], 2020); p += 2;// year
        msg[p++] = 1;                  // month
        msg[p++] = 1;                  // day
        msg[p++] = 0;                  // hour
        msg[p++] = 0;                  // minute
        msg[p++] = 0;                  // second
        msg[p++] = 0;                  // production status
        msg[p++] = 1;                  // type of data
        (void)s;
    }

    // --- Section 3 (Grid Definition) : GDT 3.0 lat/lon, 72 octets ---
    {
        size_t s = p;
        size_t lenPos = p;
        put_u32(&msg[p], 0); p += 4;    // length placeholder
        msg[p++] = 3;                   // section number
        msg[p++] = 0;                   // source of grid definition
        put_u32(&msg[p], ndpts); p += 4;// number of data points (ndpts!)
        msg[p++] = 0;                   // number of octets for optional list
        msg[p++] = 0;                   // interpretation of optional list
        put_u16(&msg[p], 0); p += 2;    // grid definition template number 3.0
        // GDT 3.0 body (lat/lon). Fill minimal values, nx/ny derived too.
        msg[p++] = 6;                   // shape of earth
        msg[p++] = 0;                   // scale factor of radius
        put_u32(&msg[p], 0); p += 4;    // scaled value of radius
        msg[p++] = 0;                   // scale factor major axis
        put_u32(&msg[p], 0); p += 4;    // scaled value major axis
        msg[p++] = 0;                   // scale factor minor axis
        put_u32(&msg[p], 0); p += 4;    // scaled value minor axis
        // Nx, Ny : use low 16 bits of ndpts split so product roughly ndpts.
        uint32_t nx = (ndpts & 0xffff);
        if (nx == 0) nx = 1;
        uint32_t ny = (nx != 0) ? (ndpts / nx) : 1;
        if (ny == 0) ny = 1;
        put_u32(&msg[p], nx); p += 4;   // Ni
        put_u32(&msg[p], ny); p += 4;   // Nj
        put_u32(&msg[p], 0); p += 4;    // basic angle
        put_u32(&msg[p], 0); p += 4;    // subdivisions
        put_u32(&msg[p], 0); p += 4;    // La1
        put_u32(&msg[p], 0); p += 4;    // Lo1
        msg[p++] = 0x30;                // resolution and component flags
        put_u32(&msg[p], 0); p += 4;    // La2
        put_u32(&msg[p], 0); p += 4;    // Lo2
        put_u32(&msg[p], 1); p += 4;    // Di
        put_u32(&msg[p], 1); p += 4;    // Dj
        msg[p++] = 0x40;                // scanning mode
        uint32_t s3len = (uint32_t)(p - s);
        put_u32(&msg[lenPos], s3len);
    }

    // --- Section 4 (Product Definition) : PDT 4.0, 34 octets ---
    {
        size_t s = p;
        size_t lenPos = p;
        put_u32(&msg[p], 0); p += 4;    // length placeholder
        msg[p++] = 4;                   // section number
        put_u16(&msg[p], 0); p += 2;    // number of coordinate values
        put_u16(&msg[p], 0); p += 2;    // product definition template number 4.0
        // PDT 4.0 body (minimal)
        msg[p++] = 0;                   // parameter category
        msg[p++] = 0;                   // parameter number
        msg[p++] = 2;                   // type of generating process
        msg[p++] = 0;                   // background process
        msg[p++] = 0;                   // generating process id
        put_u16(&msg[p], 0); p += 2;    // hours of obs cutoff
        msg[p++] = 0;                   // minutes of obs cutoff
        msg[p++] = 1;                   // indicator of unit of time range
        put_u32(&msg[p], 0); p += 4;    // forecast time
        msg[p++] = 1;                   // type of first fixed surface
        msg[p++] = 0;                   // scale factor first surface
        put_u32(&msg[p], 0); p += 4;    // scaled value first surface
        msg[p++] = 255;                 // type of second fixed surface
        msg[p++] = 0;                   // scale factor second surface
        put_u32(&msg[p], 0); p += 4;    // scaled value second surface
        uint32_t s4len = (uint32_t)(p - s);
        put_u32(&msg[lenPos], s4len);
    }

    // --- Section 5 (Data Representation) : complex packing DRT 5.2/5.3 ---
    {
        size_t s = p;
        size_t lenPos = p;
        put_u32(&msg[p], 0); p += 4;    // length placeholder
        msg[p++] = 5;                   // section number
        put_u32(&msg[p], ndpts); p += 4;// number of data points
        put_u16(&msg[p], idrsnum); p += 2; // data representation template number

        // DRT 5.2 / 5.3 template entries.
        put_u32(&msg[p], refval); p += 4;      // [0] reference value (IEEE)
        put_u16(&msg[p], binscale); p += 2;    // [1] binary scale factor
        put_u16(&msg[p], decscale); p += 2;    // [2] decimal scale factor
        msg[p++] = nbits;                      // [3] number of bits
        msg[p++] = origtype;                   // [4] type of original values
        msg[p++] = splitmethod;                // [5] group splitting method
        msg[p++] = missmgmt;                   // [6] missing value management
        put_u32(&msg[p], 0); p += 4;           // [7] primary missing value
        put_u32(&msg[p], 0); p += 4;           // [8] secondary missing value
        put_u32(&msg[p], NG); p += 4;          // [9] NG number of groups
        msg[p++] = refgw;                      // [10] ref for group widths
        msg[p++] = nbits_gw;                   // [11] nbits for group widths
        put_u32(&msg[p], refgl); p += 4;       // [12] ref for group lengths
        msg[p++] = glinc;                      // [13] length increment
        put_u32(&msg[p], lastgl); p += 4;      // [14] true length of last group
        msg[p++] = nbits_gl;                   // [15] nbits for scaled group lengths

        if (idrsnum == 3) {
            // DRT 5.3 extra octets: spatial differencing order + extra descriptors
            msg[p++] = take8(2);               // order of spatial differencing
            msg[p++] = take8(2);               // nbytes for extra descriptors
        }
        uint32_t s5len = (uint32_t)(p - s);
        put_u32(&msg[lenPos], s5len);
    }

    // --- Section 6 (Bitmap) : no bitmap ---
    {
        size_t s = p;
        put_u32(&msg[p], 6); p += 4;    // length = 6
        msg[p++] = 6;                   // section number
        msg[p++] = 255;                 // bitmap indicator: no bitmap
        (void)s;
    }

    // --- Section 7 (Data) : short payload ---
    {
        size_t lenPos = p;
        put_u32(&msg[p], 0); p += 4;    // length placeholder
        msg[p++] = 7;                   // section number
        // Make sure we have room; payload copied here.
        size_t avail = sizeof(msg) - p - 4; // leave room for "7777"
        size_t copyLen = payloadLen;
        if (copyLen > avail) copyLen = avail;
        if (copyLen > 0) {
            memcpy(&msg[p], payload, copyLen);
            p += copyLen;
        }
        uint32_t s7len = (uint32_t)(p - lenPos);
        put_u32(&msg[lenPos], s7len);
    }

    // --- Section 8 : "7777" ---
    msg[p++] = '7'; msg[p++] = '7'; msg[p++] = '7'; msg[p++] = '7';

    // Fill in total length (last 4 bytes of the 8-byte field).
    put_u32(&msg[totalLenPos], 0);
    put_u32(&msg[totalLenPos + 4], (uint32_t)p);

    // ---- Hand the constructed GRIB2 message to GDAL via vsimem ----
    VSILFILE *fp = VSIFileFromMemBuffer(
        kMemName, reinterpret_cast<GByte *>(msg), (vsi_l_offset)p, FALSE);
    if (fp) VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    const char *const allowed[] = {"GRIB", nullptr};
    GDALDatasetH hDS = GDALOpenEx(kMemName, GDAL_OF_RASTER | GDAL_OF_READONLY,
                                  allowed, nullptr, nullptr);
    if (hDS) {
        // Touch the raster band(s) to exercise LoadData paths too.
        int nBands = GDALGetRasterCount(hDS);
        for (int b = 1; b <= nBands && b <= 4; b++) {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, b);
            if (hBand) {
                int nXSize = GDALGetRasterBandXSize(hBand);
                int nYSize = GDALGetRasterBandYSize(hBand);
                if (nXSize > 0 && nYSize > 0 &&
                    (double)nXSize * nYSize < 1e6) {
                    double val = 0;
                    GDALRasterIO(hBand, GF_Read, 0, 0, 1, 1, &val, 1, 1,
                                 GDT_Float64, 0, 0);
                }
            }
        }
        GDALClose(hDS);
    }

    CPLPopErrorHandler();
    VSIUnlink(kMemName);

    return 0;
}