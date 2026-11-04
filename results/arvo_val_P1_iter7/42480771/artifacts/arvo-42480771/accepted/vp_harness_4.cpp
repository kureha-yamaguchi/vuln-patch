#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_error.h"
#include "cpl_vsi.h"

// This harness targets H5: the g2_unpack4 (Section 4 PDS parsing) route.
//
// Root cause: gbits() is called with a count derived from a template table
// (how many PDS template entries to extract) without validating that
// Section 4 actually contains that many bytes. g2_unpack4 reads ipdstmpl
// entries from cgrib+ipos using gbits over a message buffer whose real
// length is smaller than mappdslen*2 bytes implied by the product
// definition template number, driving gbits past the allocated message.
//
// We build a GRIB2 skeleton in memory and let the fuzzer own the Section 4
// product definition template number (which selects how many entries get
// pulled via gbits) and the Section 4 declared length (which controls how
// truncated the section is relative to that entry count). We then open the
// in-memory file through the GRIB driver's public entry point (GDALOpenEx),
// which drives GRIBDataset::Open -> ReadGribData -> ReadGrib2Record ->
// g2_getfld -> g2_unpack4.
//
// This route differs from the simple-packing PoC: the controlling fields
// are the PDS template number and Section 4 truncation, not the DRS/Section 7
// simple-packing fields.

static void put_u16(unsigned char *p, unsigned v) {
    p[0] = (unsigned char)((v >> 8) & 0xFF);
    p[1] = (unsigned char)(v & 0xFF);
}
static void put_u32(unsigned char *p, unsigned v) {
    p[0] = (unsigned char)((v >> 24) & 0xFF);
    p[1] = (unsigned char)((v >> 16) & 0xFF);
    p[2] = (unsigned char)((v >> 8) & 0xFF);
    p[3] = (unsigned char)(v & 0xFF);
}

static void EnsureInit() {
    static bool inited = false;
    if (!inited) {
        GDALAllRegister();
        inited = true;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    EnsureInit();

    // Carve a few controlling fields from the front of the fuzz input.
    // Keep the remainder as the raw payload spliced into the message so the
    // original PoC bytes still feed section contents meaningfully.
    if (size < 8)
        return 0;

    // Fuzzer owns the PDS (Section 4) product definition template number
    // and the declared Section 4 length (truncation).
    unsigned pdtNum   = (unsigned)data[0] | ((unsigned)data[1] << 8); // template 4.N
    unsigned numCoord = (unsigned)data[2];        // number of coordinate values
    unsigned sec4len  = (unsigned)data[3] + 9;    // declared Section 4 length (short)
    unsigned ndpts    = (unsigned)data[4] | ((unsigned)data[5] << 8); // grid points (Sec3)
    unsigned drsNum   = (unsigned)data[6];        // DRS template number (Sec5)
    unsigned nbits    = (unsigned)data[7];        // bits per value (DRS 5.0 idrstmpl[3])

    const uint8_t *payload = data + 8;
    size_t payloadLen = size - 8;

    // Build a GRIB2 message in memory.
    // Layout:
    //   Section 0  (16 bytes)  "GRIB" + reserved + discipline + edition + total len(8)
    //   Section 1  (identification)
    //   Section 3  (grid definition) -> sets ndpts
    //   Section 4  (product definition) -> PDS template; truncated via sec4len
    //   Section 5  (data representation)
    //   Section 6  (bitmap, none)
    //   Section 7  (data)
    //   "7777"

    unsigned char msg[4096];
    size_t pos = 0;
    memset(msg, 0, sizeof(msg));

    // --- Section 0 ---
    memcpy(msg + pos, "GRIB", 4); pos += 4;
    msg[pos++] = 0;          // reserved
    msg[pos++] = 0;          // reserved
    msg[pos++] = 0;          // discipline
    msg[pos++] = 2;          // edition = 2
    // total length (8 bytes) filled at the end
    size_t totalLenOff = pos;
    put_u32(msg + pos, 0); pos += 4;
    put_u32(msg + pos, 0); pos += 4;

    // --- Section 1 (identification) ---
    {
        size_t s1 = pos;
        put_u32(msg + pos, 21); pos += 4;   // length
        msg[pos++] = 1;                     // section number
        put_u16(msg + pos, 0); pos += 2;    // center
        put_u16(msg + pos, 0); pos += 2;    // subcenter
        msg[pos++] = 2;                     // master table version
        msg[pos++] = 1;                     // local table version
        msg[pos++] = 1;                     // significance of ref time
        put_u16(msg + pos, 2024); pos += 2; // year
        msg[pos++] = 1;                     // month
        msg[pos++] = 1;                     // day
        msg[pos++] = 0;                     // hour
        msg[pos++] = 0;                     // minute
        msg[pos++] = 0;                     // second
        msg[pos++] = 0;                     // production status
        msg[pos++] = 1;                     // type of data
        (void)s1;
    }

    // --- Section 3 (grid definition) : template 3.0 (lat/lon) ---
    {
        size_t s3 = pos;
        // Use a modest fixed length; fill ndpts with fuzz value.
        unsigned len3 = 72;
        put_u32(msg + pos, len3); pos += 4; // length
        msg[pos++] = 3;                     // section number
        msg[pos++] = 0;                     // source of grid def
        put_u32(msg + pos, ndpts); pos += 4; // number of data points
        msg[pos++] = 0;                     // num octets for optional list
        msg[pos++] = 0;                     // interpretation
        put_u16(msg + pos, 0); pos += 2;    // grid definition template number = 0
        // pad out to len3
        while (pos < s3 + len3 && pos < sizeof(msg))
            msg[pos++] = 0;
        (void)s3;
    }

    // --- Section 4 (product definition) : fuzzer-controlled template & length ---
    {
        size_t s4 = pos;
        // Declared length is the fuzzer-controlled (short) sec4len. The actual
        // template bytes we write out are deliberately few, so g2_unpack4,
        // trusting the PDT number's table-driven entry count, calls gbits over
        // a region extending past what Section 4 provides.
        put_u32(msg + pos, sec4len); pos += 4;   // length (declared, possibly short)
        msg[pos++] = 4;                           // section number
        put_u16(msg + pos, (unsigned)numCoord); pos += 2; // num coord values after template
        put_u16(msg + pos, pdtNum); pos += 2;     // product definition template number (fuzzed)
        // Splice some payload bytes as the template body so the fuzzer can vary it.
        size_t copyN = payloadLen;
        if (copyN > 64) copyN = 64;
        if (pos + copyN > sizeof(msg)) copyN = sizeof(msg) - pos;
        if (copyN > 0) { memcpy(msg + pos, payload, copyN); pos += copyN; }
        (void)s4;
    }

    // --- Section 5 (data representation) ---
    {
        size_t s5 = pos;
        unsigned len5 = 21;
        put_u32(msg + pos, len5); pos += 4;  // length
        msg[pos++] = 5;                      // section number
        put_u32(msg + pos, ndpts); pos += 4; // number of data points
        put_u16(msg + pos, (unsigned)drsNum); pos += 2; // DRS template number (fuzzed)
        // DRS template 5.0: reference(4), binary scale(2), decimal scale(2),
        // number of bits(1), field type(1)
        put_u32(msg + pos, 0); pos += 4;     // reference value
        put_u16(msg + pos, 0); pos += 2;     // binary scale factor
        put_u16(msg + pos, 0); pos += 2;     // decimal scale factor
        msg[pos++] = (unsigned char)(nbits & 0xFF); // number of bits
        msg[pos++] = 0;                      // type of original field
        // pad to len5 if needed
        while (pos < s5 + len5 && pos < sizeof(msg))
            msg[pos++] = 0;
        (void)s5;
    }

    // --- Section 6 (bitmap, none) ---
    {
        put_u32(msg + pos, 6); pos += 4;  // length
        msg[pos++] = 6;                   // section number
        msg[pos++] = 255;                 // bitmap indicator: 255 = none
    }

    // --- Section 7 (data) : small, mostly from payload ---
    {
        size_t s7 = pos;
        size_t avail = 0;
        if (payloadLen > 64) avail = payloadLen - 64;
        if (avail > 64) avail = 64;
        unsigned len7 = (unsigned)(5 + avail);
        put_u32(msg + pos, len7); pos += 4; // length
        msg[pos++] = 7;                     // section number
        if (avail > 0 && pos + avail <= sizeof(msg)) {
            memcpy(msg + pos, payload + (payloadLen - 64 > 0 ? 64 : 0), avail);
            pos += avail;
        }
        (void)s7;
    }

    // --- "7777" end marker ---
    if (pos + 4 > sizeof(msg))
        return 0;
    memcpy(msg + pos, "7777", 4); pos += 4;

    // Fill total length in Section 0 (low 32 bits).
    put_u32(msg + totalLenOff + 4, (unsigned)pos);

    // Write to an in-memory VSI file and open through the GRIB driver.
    const char *fname = "/vsimem/h5_grib_sec4.grb2";
    VSILFILE *fp = VSIFileFromMemBuffer(
        fname, reinterpret_cast<GByte *>(msg), (vsi_l_offset)pos, FALSE);
    if (fp == nullptr)
        return 0;
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    const char *const allowed[] = { "GRIB", nullptr };
    GDALDatasetH hDS = GDALOpenEx(fname, GDAL_OF_RASTER | GDAL_OF_READONLY,
                                  allowed, nullptr, nullptr);
    if (hDS != nullptr) {
        // Touch a band to drive LoadData on the fixed build (new route).
        int nBands = GDALGetRasterCount(hDS);
        if (nBands > 0) {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, 1);
            if (hBand != nullptr) {
                int nx = GDALGetRasterBandXSize(hBand);
                int ny = GDALGetRasterBandYSize(hBand);
                if (nx > 0 && ny > 0 &&
                    (double)nx * (double)ny < 1024.0 * 1024.0) {
                    double *buf = (double *)VSIMalloc(
                        (size_t)nx * (size_t)ny * sizeof(double));
                    if (buf) {
                        GDALRasterIO(hBand, GF_Read, 0, 0, nx, ny, buf,
                                     nx, ny, GDT_Float64, 0, 0);
                        VSIFree(buf);
                    }
                }
            }
        }
        GDALClose(hDS);
    }

    CPLPopErrorHandler();
    VSIUnlink(fname);
    return 0;
}