#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_error.h"
#include "cpl_vsi.h"

// Build a minimal GRIB2 message that routes section 5 to the PNG DRS template
// (idrsnum 41), so g2_unpack7 takes the PNG branch -> dec_png -> pngunpack -> gbits.
// Fuzzer owns: grid dimensions (-> ndpts), nbits (idrstmpl[3]), and the section-7
// payload (the "PNG" stream), letting it create an ndpts/nbits vs. buffer mismatch.

static void put_u16(unsigned char *p, uint32_t v) {
    p[0] = (unsigned char)((v >> 8) & 0xff);
    p[1] = (unsigned char)(v & 0xff);
}
static void put_u32(unsigned char *p, uint32_t v) {
    p[0] = (unsigned char)((v >> 24) & 0xff);
    p[1] = (unsigned char)((v >> 16) & 0xff);
    p[2] = (unsigned char)((v >> 8) & 0xff);
    p[3] = (unsigned char)(v & 0xff);
}
static void put_u64(unsigned char *p, uint64_t v) {
    for (int i = 0; i < 8; i++)
        p[i] = (unsigned char)((v >> (8 * (7 - i))) & 0xff);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static bool inited = false;
    if (!inited) {
        GDALAllRegister();
        CPLSetConfigOption("CPL_TMPDIR", "/tmp");
        inited = true;
    }

    // Carve controlling fields.
    // We need a few header bytes; remainder is the section-7 (PNG) payload.
    if (size < 12)
        return 0;

    // Grid dimensions -> ndpts = Nx * Ny. Let the fuzzer pick them (unclamped
    // in the sense that we feed the full carved 16-bit range to the template).
    uint32_t Nx = ((uint32_t)data[0] << 8) | data[1];
    uint32_t Ny = ((uint32_t)data[2] << 8) | data[3];
    // nbits per value (idrstmpl[3]).
    uint32_t nbits = data[4];
    // Scan mode / misc carve byte (unused semantically but keeps fuzzer bits live).
    uint32_t drsExtra = data[5];

    // The rest is the raw section-7 payload the library will try to decode as PNG.
    const uint8_t *payload = data + 6;
    size_t payloadLen = size - 6;
    if (payloadLen > 4096) payloadLen = 4096; // keep per-input work small

    // ---- Assemble the GRIB2 message in memory ----
    // Section lengths:
    //  Sect0: 16 bytes
    //  Sect1: 21 bytes (minimal identification)
    //  Sect3: 72 bytes (grid definition, template 3.0 lat/lon)
    //  Sect4: 34 bytes (product definition, template 4.0)
    //  Sect5: 23 bytes (DRS template 5.41 PNG: 6 header + 5*... payload)
    //  Sect6: 6  bytes (no bitmap)
    //  Sect7: 5 + payloadLen
    //  Sect8: 4 bytes ("7777")

    const uint32_t S0 = 16;
    const uint32_t S1 = 21;
    const uint32_t S3 = 72;
    const uint32_t S4 = 34;
    const uint32_t S5 = 23;
    const uint32_t S6 = 6;
    const uint32_t S7 = 5 + (uint32_t)payloadLen;
    const uint32_t S8 = 4;

    const uint32_t total = S0 + S1 + S3 + S4 + S5 + S6 + S7 + S8;

    unsigned char *msg = (unsigned char *)malloc(total);
    if (!msg)
        return 0;
    memset(msg, 0, total);

    uint32_t off = 0;

    // ---- Section 0 ----
    memcpy(msg + off, "GRIB", 4);
    msg[off + 4] = 0;              // reserved
    msg[off + 5] = 0;              // reserved
    msg[off + 6] = 0;              // discipline
    msg[off + 7] = 2;             // edition 2
    put_u64(msg + off + 8, total); // total length (8 bytes)
    off += S0;

    // ---- Section 1 (Identification) ----
    put_u32(msg + off, S1);
    msg[off + 4] = 1;            // section number
    // originating centre etc. zeros; year/month/day minimal valid-ish
    put_u16(msg + off + 12, 2000);
    msg[off + 14] = 1; // month
    msg[off + 15] = 1; // day
    off += S1;

    // ---- Section 3 (Grid Definition, template 3.0) ----
    put_u32(msg + off, S3);
    msg[off + 4] = 3;            // section number
    msg[off + 5] = 0;           // source of grid definition
    // number of data points (octets 7-10)
    uint32_t ndpts = Nx * Ny;
    put_u32(msg + off + 6, ndpts);
    msg[off + 10] = 0;          // num octets for optional list
    msg[off + 11] = 0;          // interpretation
    put_u16(msg + off + 12, 0); // grid definition template number = 0 (lat/lon)
    // template 3.0 body: Nx at octet 31-34, Ny at 35-38 (1-based from sect start)
    // Place Nx/Ny into the template area so they are consistent with ndpts.
    put_u32(msg + off + 30, Nx);
    put_u32(msg + off + 34, Ny);
    off += S3;

    // ---- Section 4 (Product Definition, template 4.0) ----
    put_u32(msg + off, S4);
    msg[off + 4] = 4;            // section number
    put_u16(msg + off + 5, 0);  // number of coordinate values
    put_u16(msg + off + 7, 0);  // product definition template number = 0
    off += S4;

    // ---- Section 5 (Data Representation, template 5.41 PNG) ----
    put_u32(msg + off, S5);
    msg[off + 4] = 5;            // section number
    // number of data points where data values present (octets 6-9)
    put_u32(msg + off + 5, ndpts);
    put_u16(msg + off + 9, 41);  // DRS template number = 41 (PNG)
    // Template 5.41 body (same layout as 5.0 header portion):
    //   octet 12-15: reference value (IEEE float)
    //   octet 16-17: binary scale factor
    //   octet 18-19: decimal scale factor
    //   octet 20:    number of bits used for each packed value (nbits)
    //   octet 21:    type of original field values
    put_u32(msg + off + 11, 0);        // reference value = 0.0
    put_u16(msg + off + 15, 0);        // binary scale
    put_u16(msg + off + 17, 0);        // decimal scale
    msg[off + 19] = (unsigned char)(nbits & 0xff); // nbits (idrstmpl[3])
    msg[off + 20] = (unsigned char)(drsExtra & 0xff); // field type
    off += S5;

    // ---- Section 6 (Bit-Map) ----
    put_u32(msg + off, S6);
    msg[off + 4] = 6;            // section number
    msg[off + 5] = 255;         // bit-map indicator = 255 (no bitmap)
    off += S6;

    // ---- Section 7 (Data) ----
    put_u32(msg + off, S7);
    msg[off + 4] = 7;            // section number
    if (payloadLen > 0)
        memcpy(msg + off + 5, payload, payloadLen);
    off += S7;

    // ---- Section 8 (End) ----
    memcpy(msg + off, "7777", 4);
    off += S8;

    // ---- Feed to GDAL via in-memory file ----
    const char *fname = "/vsimem/grib_png_h2.grb2";
    VSILFILE *fp = VSIFileFromMemBuffer(fname, msg, (vsi_l_offset)total, FALSE);
    if (!fp) {
        free(msg);
        return 0;
    }
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hDS = nullptr;
    try {
        const char *allowed[] = {"GRIB", nullptr};
        hDS = GDALOpenEx(fname, GDAL_OF_RASTER | GDAL_OF_READONLY,
                         allowed, nullptr, nullptr);
    } catch (...) {
        CPLPopErrorHandler();
        VSIUnlink(fname);
        free(msg);
        return 0;
    }

    if (hDS) {
        try {
            int nBands = GDALGetRasterCount(hDS);
            for (int b = 1; b <= nBands && b <= 4; ++b) {
                GDALRasterBandH hBand = GDALGetRasterBand(hDS, b);
                if (!hBand)
                    continue;
                // Drive the band-read path -> GRIBRasterBand::LoadData ->
                // ReadGribData -> ReadGrib2Record -> ... -> pngunpack -> gbits.
                int nXSize = GDALGetRasterBandXSize(hBand);
                int nYSize = GDALGetRasterBandYSize(hBand);
                if (nXSize <= 0 || nYSize <= 0)
                    continue;
                // Read a single pixel to force decode without huge allocations.
                int rx = nXSize > 2 ? 2 : nXSize;
                int ry = nYSize > 2 ? 2 : nYSize;
                double buf[4];
                GDALRasterIO(hBand, GF_Read, 0, 0, rx, ry,
                             buf, (rx < 2 ? rx : 2), (ry < 2 ? ry : 2),
                             GDT_Float64, 0, 0);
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
    free(msg);
    return 0;
}