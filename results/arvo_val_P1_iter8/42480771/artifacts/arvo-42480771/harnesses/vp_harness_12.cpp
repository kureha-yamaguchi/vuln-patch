#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_error.h"
#include "cpl_vsi.h"

// Build a minimal GRIB2 container that selects complex packing (DRS template
// 5.2 or 5.3), with a section 7 shorter than ndpts*nbits implies, so that the
// path GDALOpen -> GRIBDataset::Open -> ReadGribData -> ReadGrib2Record ->
// unpk_grib2 -> unpk_g2ncep -> g2_getfld -> g2_unpack7 -> comunpack -> gbits
// reads past the end of the heap message buffer.
//
// The fuzzer owns nbits, Nx/Ny (ndpts) and the section-7 byte count so it can
// drive the gbits/comunpack buffer-length assumption out of range.

static void put_u16(unsigned char *p, uint16_t v)
{
    p[0] = (unsigned char)(v >> 8);
    p[1] = (unsigned char)(v & 0xff);
}

static void put_u32(unsigned char *p, uint32_t v)
{
    p[0] = (unsigned char)((v >> 24) & 0xff);
    p[1] = (unsigned char)((v >> 16) & 0xff);
    p[2] = (unsigned char)((v >> 8) & 0xff);
    p[3] = (unsigned char)(v & 0xff);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static bool inited = false;
    if (!inited) {
        GDALAllRegister();
        CPLSetConfigOption("CPL_TMPDIR", "/tmp");
        inited = true;
    }

    // Carve the controlling fields from the first bytes.  Give the fuzzer the
    // whole range for each — no clamping to "safe" values.
    if (size < 8)
        return 0;

    uint16_t nx       = (uint16_t)((data[0] << 8) | data[1]);   // grid Nx
    uint16_t ny       = (uint16_t)((data[2] << 8) | data[3]);   // grid Ny
    uint8_t  nbits    = data[4];                                // bits per value
    uint8_t  drsnum   = (data[5] & 1) ? 3 : 2;                  // complex 5.2/5.3
    uint16_t sec7len  = (uint16_t)((data[6] << 8) | data[7]);   // section 7 length

    const uint8_t *payload = data + 8;
    size_t payload_len = size - 8;

    // ---- Build the GRIB2 message ----
    // We assemble the sections into a growable buffer.
    unsigned char buf[8192];
    size_t pos = 0;

    // Section 0 (16 bytes): "GRIB" <reserved2> <discipline1> <edition1> <len8>
    memcpy(buf + pos, "GRIB", 4); pos += 4;
    buf[pos++] = 0; buf[pos++] = 0;   // reserved
    buf[pos++] = 0;                   // discipline
    buf[pos++] = 2;                   // edition 2
    size_t sec0_len_off = pos;        // 8-byte total message length filled later
    put_u32(buf + pos, 0); pos += 4;
    put_u32(buf + pos, 0); pos += 4;

    // Section 1 (Identification) - 21 bytes, minimal.
    {
        size_t s = pos;
        put_u32(buf + pos, 21); pos += 4;   // length
        buf[pos++] = 1;                     // section number
        put_u16(buf + pos, 7); pos += 2;    // originating centre
        put_u16(buf + pos, 0); pos += 2;    // sub centre
        buf[pos++] = 2;                     // master tables version
        buf[pos++] = 0;                     // local tables version
        buf[pos++] = 1;                     // significance of ref time
        put_u16(buf + pos, 2007); pos += 2; // year
        buf[pos++] = 6;  // month
        buf[pos++] = 20; // day
        buf[pos++] = 6;  // hour
        buf[pos++] = 0;  // minute
        buf[pos++] = 0;  // second
        buf[pos++] = 0;  // production status
        buf[pos++] = 1;  // type of data
        (void)s;
    }

    // Section 3 (Grid Definition), template 3.0 (lat/lon), 72 bytes typical.
    // We only need Nx and Ny to drive ndpts; keep a standard layout.
    {
        size_t s = pos;
        size_t s3len = 72;
        put_u32(buf + pos, (uint32_t)s3len); // length
        size_t s3start = pos;
        pos += 4;
        buf[pos++] = 3;                      // section number
        buf[pos++] = 0;                      // source of grid definition
        put_u32(buf + pos, (uint32_t)nx * (uint32_t)ny); pos += 4; // number of data points
        buf[pos++] = 0;                      // num octets for optional list
        buf[pos++] = 0;                      // interpretation of list
        put_u16(buf + pos, 0); pos += 2;     // grid definition template number = 0
        // Template 3.0 body: pad to s3len; set Nx at offset 30, Ny at offset 34.
        while (pos < s3start + s3len) buf[pos++] = 0;
        put_u32(buf + s3start + 30, nx);     // Ni (Nx)
        put_u32(buf + s3start + 34, ny);     // Nj (Ny)
        (void)s;
    }

    // Section 4 (Product Definition), template 4.0, minimal 34 bytes.
    {
        size_t s4len = 34;
        size_t s4start = pos;
        put_u32(buf + pos, (uint32_t)s4len); pos += 4;
        buf[pos++] = 4;                      // section number
        put_u16(buf + pos, 0); pos += 2;     // num coordinate values
        put_u16(buf + pos, 0); pos += 2;     // product definition template number = 0
        while (pos < s4start + s4len) buf[pos++] = 0;
    }

    // Section 5 (Data Representation), complex packing template 5.2 / 5.3.
    // Lay out a template-5.2/5.3 body: DRT 5.2 is 47 octets, 5.3 is 49.
    {
        size_t s5len = (drsnum == 3) ? 49 : 47;
        size_t s5start = pos;
        put_u32(buf + pos, (uint32_t)s5len); pos += 4;
        buf[pos++] = 5;                      // section number
        put_u32(buf + pos, (uint32_t)nx * (uint32_t)ny); pos += 4; // number of data points
        put_u16(buf + pos, (uint16_t)drsnum); pos += 2; // DRT number 2 or 3
        // Template 5.2/5.3 body:
        // octets 12-15: reference value (IEEE float)
        put_u32(buf + pos, 0); pos += 4;
        // octets 16-17: binary scale factor
        put_u16(buf + pos, 0); pos += 2;
        // octets 18-19: decimal scale factor
        put_u16(buf + pos, 0); pos += 2;
        // octet 20: number of bits (nbits) -> idrstmpl[3]
        buf[pos++] = nbits;
        // remaining octets: group splitting / missing value mgmt, pad with zeros
        while (pos < s5start + s5len) buf[pos++] = 0;
    }

    // Section 6 (Bit-Map) - indicator 255 = no bitmap, 6 bytes.
    {
        put_u32(buf + pos, 6); pos += 4;
        buf[pos++] = 6;    // section number
        buf[pos++] = 255;  // no bitmap
    }

    // Section 7 (Data) - deliberately short relative to ndpts*nbits.
    {
        size_t s7start = pos;
        // Clamp copied payload so we never overflow our local buffer.
        size_t copy = payload_len;
        if (copy > 1024) copy = 1024;
        size_t s7total = 5 + copy; // 4-byte len + 1-byte secnum + payload
        // Advertise the fuzzer-chosen length (may be inconsistent on purpose).
        put_u32(buf + pos, (uint32_t)sec7len); pos += 4;
        buf[pos++] = 7;   // section number
        if (copy && (pos + copy) <= sizeof(buf)) {
            memcpy(buf + pos, payload, copy);
            pos += copy;
        }
        (void)s7start; (void)s7total;
        if (pos + 32 > sizeof(buf))
            return 0;
    }

    // Section 8 (End) - "7777".
    memcpy(buf + pos, "7777", 4); pos += 4;

    // Fill the 8-byte total message length in section 0.
    put_u32(buf + sec0_len_off, 0);
    put_u32(buf + sec0_len_off + 4, (uint32_t)pos);

    // Hand the assembled message to GDAL's GRIB driver through /vsimem.
    const char *fname = "/vsimem/grib_h1_comunpack.grib2";
    VSILFILE *fp = VSIFileFromMemBuffer(
        fname, reinterpret_cast<GByte *>(buf), (vsi_l_offset)pos, FALSE);
    if (fp)
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    const char *drivers[] = { "GRIB", nullptr };
    GDALDatasetH hDS = nullptr;
    try {
        hDS = GDALOpenEx(fname, GDAL_OF_RASTER, drivers, nullptr, nullptr);
    } catch (...) {
        CPLPopErrorHandler();
        VSIUnlink(fname);
        return 0;
    }

    if (hDS) {
        try {
            int nBands = GDALGetRasterCount(hDS);
            for (int b = 1; b <= nBands; ++b) {
                GDALRasterBandH hBand = GDALGetRasterBand(hDS, b);
                if (!hBand) continue;
                int nXSize = GDALGetRasterBandXSize(hBand);
                int nYSize = GDALGetRasterBandYSize(hBand);
                if (nXSize > 0 && nYSize > 0 &&
                    (double)nXSize * (double)nYSize < 1000000.0) {
                    double v = 0.0;
                    GDALRasterIO(hBand, GF_Read, 0, 0, 1, 1,
                                 &v, 1, 1, GDT_Float64, 0, 0);
                }
            }
        } catch (...) {
        }
        GDALClose(hDS);
    }

    CPLPopErrorHandler();
    VSIUnlink(fname);
    return 0;
}