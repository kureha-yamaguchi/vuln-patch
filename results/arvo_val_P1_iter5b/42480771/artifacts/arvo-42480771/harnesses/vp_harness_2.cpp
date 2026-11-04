#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_error.h"
#include "cpl_vsi.h"

// Build a GRIB2 message in memory that drives the GRIB driver into
// g2_unpack7 with DRS template number 50 (Spectral Simple), then open it
// with GDALOpen so the full ReadGribData -> ReadGrib2Record -> unpk_g2ncep
// -> g2_getfld -> g2_unpack7 -> simunpack -> gbits path is exercised.
//
// The fuzzer owns ndpts (via Nx*Ny from section 3) and nbits (via the DRS
// template byte) while section 7 stays short, so simunpack's gbits call can
// read past the end of the allocated packed buffer.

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

    // Carve a few controlling fields from the fuzz input.
    // Nx, Ny -> ndpts; nbits -> per-point bit width. Give libFuzzer the
    // whole range (no clamping to "safe" values).
    uint32_t nx = 1, ny = 1;
    uint8_t nbits = 0;
    uint16_t drtnum = 50;

    if (size >= 9) {
        nx = ((uint32_t)data[0] << 8) | data[1];
        ny = ((uint32_t)data[2] << 8) | data[3];
        nbits = data[4];
        // Alternate between DRT 50 and 51 based on a fuzz byte.
        drtnum = (data[5] & 1) ? 51 : 50;
    } else {
        // Fall back to the recorded-PoC style small message so the seed
        // still parses.
        nx = 1;
        ny = 1;
        nbits = 8;
        drtnum = 50;
    }

    // ---- Build the GRIB2 message ----
    // Sections: 0 (indicator), 1 (identification), 3 (grid def),
    //           4 (product def), 5 (data representation), 7 (data), 8 (end)

    unsigned char msg[512];
    size_t off = 0;

    // Section 0: "GRIB" + reserved(2) + discipline(1) + edition(1) + total len(8)
    memcpy(msg + off, "GRIB", 4); off += 4;
    msg[off++] = 0; // reserved
    msg[off++] = 0; // reserved
    msg[off++] = 0; // discipline
    msg[off++] = 2; // edition 2
    size_t totalLenPos = off;
    put_u32(msg + off, 0); off += 4; // high 4 bytes of total length
    put_u32(msg + off, 0); off += 4; // low 4 bytes (filled later)

    // Section 1: Identification. length(4) + secnum(1=1) + body(16)
    {
        size_t s = off;
        put_u32(msg + off, 21); off += 4; // length = 21
        msg[off++] = 1; // section number
        put_u16(msg + off, 7); off += 2; // centre
        put_u16(msg + off, 0); off += 2; // sub centre
        msg[off++] = 2; // master tables version
        msg[off++] = 1; // local tables version
        msg[off++] = 1; // significance of ref time
        put_u16(msg + off, 2023); off += 2; // year
        msg[off++] = 6; // month
        msg[off++] = 20; // day
        msg[off++] = 6; // hour
        msg[off++] = 0; // minute
        msg[off++] = 0; // second
        msg[off++] = 0; // production status
        msg[off++] = 1; // type of data
        (void)s;
    }

    // Section 3: Grid Definition. length(4) + secnum(1=3) + body
    // Template 3.0 (lat/lon). We set Nx and Ny; grid point count = Nx*Ny.
    {
        put_u32(msg + off, 72); off += 4; // length
        msg[off++] = 3; // section number
        msg[off++] = 0; // source of grid def
        put_u32(msg + off, nx * ny); off += 4; // number of data points
        msg[off++] = 0; // num octets for optional list
        msg[off++] = 0; // interpretation of list
        put_u16(msg + off, 0); off += 2; // grid def template number 3.0
        // Grid definition template 3.0 body (shape of earth etc.)
        msg[off++] = 6; // shape of earth
        msg[off++] = 0; // scale factor of radius
        put_u32(msg + off, 0); off += 4; // scaled value of radius
        msg[off++] = 0; put_u32(msg + off, 0); off += 4; // major axis
        msg[off++] = 0; put_u32(msg + off, 0); off += 4; // minor axis
        put_u32(msg + off, nx); off += 4; // Ni (Nx)
        put_u32(msg + off, ny); off += 4; // Nj (Ny)
        put_u32(msg + off, 0); off += 4; // basic angle
        put_u32(msg + off, 0); off += 4; // subdivisions
        put_u32(msg + off, 0); off += 4; // La1
        put_u32(msg + off, 0); off += 4; // Lo1
        msg[off++] = 0; // resolution/component flags
        put_u32(msg + off, 0); off += 4; // La2
        put_u32(msg + off, 0); off += 4; // Lo2
        put_u32(msg + off, 1); off += 4; // Di
        put_u32(msg + off, 1); off += 4; // Dj
        msg[off++] = 0; // scanning mode
    }

    // Section 4: Product Definition. length(4) + secnum(1=4) + body
    {
        put_u32(msg + off, 34); off += 4; // length
        msg[off++] = 4; // section number
        put_u16(msg + off, 0); off += 2; // num coord values after template
        put_u16(msg + off, 0); off += 2; // product def template number 4.0
        // PDT 4.0 body (25 octets)
        msg[off++] = 0;  // parameter category
        msg[off++] = 0;  // parameter number
        msg[off++] = 2;  // type of generating process
        msg[off++] = 0;  // background process
        msg[off++] = 0;  // generating process id
        put_u16(msg + off, 0); off += 2; // hours of obs cutoff
        msg[off++] = 0;  // minutes of obs cutoff
        msg[off++] = 1;  // indicator of unit of time range
        put_u32(msg + off, 0); off += 4; // forecast time
        msg[off++] = 1;  // type of first fixed surface
        msg[off++] = 0;  // scale factor first fixed surface
        put_u32(msg + off, 0); off += 4; // scaled value first fixed surface
        msg[off++] = 255; // type of second fixed surface
        msg[off++] = 0;  // scale factor second fixed surface
        put_u32(msg + off, 0); off += 4; // scaled value second fixed surface
    }

    // Section 5: Data Representation. length(4) + secnum(1=5) + body
    // DRS template 5.50 / 5.51 (spectral). Template 5.0-style body with
    // reference value, binary scale, decimal scale, nbits, type.
    {
        put_u32(msg + off, 23); off += 4; // length
        msg[off++] = 5; // section number
        put_u32(msg + off, nx * ny); off += 4; // number of data points
        put_u16(msg + off, drtnum); off += 2; // DRT number (50 or 51)
        // DRS template body:
        put_u32(msg + off, 0); off += 4; // reference value (IEEE float bits)
        put_u16(msg + off, 0); off += 2; // binary scale factor
        put_u16(msg + off, 0); off += 2; // decimal scale factor
        msg[off++] = nbits; // number of bits per value
        msg[off++] = 0; // type of original field values
    }

    // Section 7: Data. Keep it deliberately short so the packed buffer does
    // not actually hold ndpts*nbits bits.
    {
        put_u32(msg + off, 6); off += 4; // length = 6 (header 5 + 1 data byte)
        msg[off++] = 7; // section number
        msg[off++] = 0; // single packed data byte (undersized on purpose)
    }

    // Section 8: End "7777"
    memcpy(msg + off, "7777", 4); off += 4;

    // Patch total length (low 4 bytes).
    put_u32(msg + totalLenPos + 4, (uint32_t)off);

    // Write the message to an in-memory file and open it with GDAL.
    const char *fname = "/vsimem/grib_h2.grib2";
    VSILFILE *fp = VSIFileFromMemBuffer(
        fname, reinterpret_cast<GByte *>(msg), off, FALSE);
    if (fp == nullptr) {
        return 0;
    }
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);
    GDALDatasetH hDS = GDALOpenEx(fname, GDAL_OF_RASTER, nullptr, nullptr,
                                  nullptr);
    if (hDS != nullptr) {
        GDALClose(hDS);
    }
    CPLPopErrorHandler();

    VSIUnlink(fname);
    return 0;
}