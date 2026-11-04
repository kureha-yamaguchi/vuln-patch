#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_error.h"
#include "cpl_vsi.h"

// Minimal GRIB2 container builder for the H5 (g2_unpack6 / bitmap) route.
// We keep the fixed magic/version header that makes the GRIB driver take the
// GRIB2 branch, and splice fuzzer-controlled bytes into the fields that matter:
//   - Nx*Ny (section 3 grid point count -> ngpts passed to g2_unpack6)
//   - section 6 length and its payload (short bitmap -> gbits overrun)
// The fuzzer owns these ranges; we do NOT clamp them to "safe" values.

static void put_u32(unsigned char *p, uint32_t v)
{
    p[0] = (unsigned char)((v >> 24) & 0xFF);
    p[1] = (unsigned char)((v >> 16) & 0xFF);
    p[2] = (unsigned char)((v >> 8) & 0xFF);
    p[3] = (unsigned char)(v & 0xFF);
}
static void put_u16(unsigned char *p, uint16_t v)
{
    p[0] = (unsigned char)((v >> 8) & 0xFF);
    p[1] = (unsigned char)(v & 0xFF);
}

static void ensure_registered()
{
    static bool done = false;
    if (!done)
    {
        GDALAllRegister();
        done = true;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    ensure_registered();

    // Carve controlling fields from the fuzz input.
    // First bytes drive the grid point count (Nx, Ny) and the section-6
    // payload length; the remainder becomes extra message bytes the fuzzer
    // can mutate freely.
    if (size < 8)
        return 0;

    // Nx and Ny each from 2 fuzz bytes (0..65535). Grid point count = Nx*Ny.
    uint32_t Nx = (uint32_t)((data[0] << 8) | data[1]);
    uint32_t Ny = (uint32_t)((data[2] << 8) | data[3]);
    // number of bytes actually supplied for the bitmap payload (fuzzer owned)
    uint32_t bmBytes = (uint32_t)((data[4] << 8) | data[5]);
    // bitmap indicator: 0 => bitmap present and contained in this section
    uint8_t bmIndicator = data[6];
    // scan/other grid byte, fuzzer owned
    (void)data[7];

    // Keep the container bounded so the fuzzer runs fast.
    if (bmBytes > 4096)
        bmBytes = 4096;

    // ---- Build GRIB2 message in memory ----
    // We allocate a generous buffer and lay out sections 0..8.
    // Section 0 (16 bytes): "GRIB" + reserved + discipline + edition(2) + total len(8)
    // Section 1 (identification) - minimal.
    // Section 3 (grid definition) - we set grid template number and Nx, Ny.
    // Section 4 (product definition) - minimal, template 0.
    // Section 5 (data representation) - simple packing, nbits small.
    // Section 6 (bitmap) - indicator 0 (present) with a SHORT payload.
    // Section 7 (data) - small.
    // Section 8: "7777".

    size_t cap = 4096 + (size_t)bmBytes + size + 256;
    unsigned char *msg = (unsigned char *)calloc(1, cap);
    if (!msg)
        return 0;

    size_t pos = 0;

    // ---- Section 0 ----
    memcpy(msg + pos, "GRIB", 4);
    msg[pos + 4] = 0;              // reserved
    msg[pos + 5] = 0;              // reserved
    msg[pos + 6] = 0;              // discipline
    msg[pos + 7] = 2;              // edition 2
    // total length (8 bytes) filled in at the end
    size_t totalLenOff = pos + 8;
    pos += 16;

    // ---- Section 1 (Identification) ----
    // Use a canonical length-21 section.
    size_t sect1Off = pos;
    put_u32(msg + pos, 21);        // length
    msg[pos + 4] = 1;              // section number
    // bytes 5.. : centre, subcentre, master table ver, etc. Leave zeros,
    // but set a plausible significance of reference time structure.
    msg[pos + 5] = 0; msg[pos + 6] = 0; // centre
    msg[pos + 7] = 0; msg[pos + 8] = 0; // subcentre
    msg[pos + 9] = 2;              // master tables version
    msg[pos + 10] = 0;             // local tables version
    msg[pos + 11] = 0;             // significance of ref time
    put_u16(msg + pos + 12, 2024); // year
    msg[pos + 14] = 1;             // month
    msg[pos + 15] = 1;             // day
    msg[pos + 16] = 0;             // hour
    msg[pos + 17] = 0;             // minute
    msg[pos + 18] = 0;             // second
    msg[pos + 19] = 0;             // production status
    msg[pos + 20] = 1;             // type of data
    pos += 21;
    (void)sect1Off;

    // ---- Section 3 (Grid Definition) ----
    // Template 3.0 (lat/lon). mapgrid length for 3.0 is 19 entries.
    // We give a length consistent with a 72-byte section and populate Nx/Ny.
    // Standard template 3.0 layout places Ni (Nx) at octets 31-34 and
    // Nj (Ny) at octets 35-38 (1-based within the section).
    size_t sect3Off = pos;
    uint32_t sect3Len = 72;
    put_u32(msg + pos, sect3Len);  // length
    msg[pos + 4] = 3;              // section number
    msg[pos + 5] = 0;              // source of grid definition
    // Number of data points (octets 7-10) = Nx*Ny. This drives ngrdpts.
    uint32_t ngrdpts = Nx * Ny;    // may overflow; fuzzer owns it
    put_u32(msg + pos + 6, ngrdpts);
    msg[pos + 10] = 0;             // number of octets for optional list
    msg[pos + 11] = 0;             // interpretation of list
    // Grid definition template number (octets 13-14) = 0 (lat/lon)
    put_u16(msg + pos + 12, 0);
    // Shape of earth etc (octets 15..) - leave defaults.
    msg[pos + 14] = 6;             // shape of the earth (6 = spherical r=6371229)
    // Ni / Nx at octets 31-34 (0-based 30..33)
    put_u32(msg + pos + 30, Nx);
    // Nj / Ny at octets 35-38 (0-based 34..37)
    put_u32(msg + pos + 34, Ny);
    pos += sect3Len;
    (void)sect3Off;

    // ---- Section 4 (Product Definition) ----
    // Template 4.0, length 34 is standard.
    size_t sect4Off = pos;
    uint32_t sect4Len = 34;
    put_u32(msg + pos, sect4Len);  // length
    msg[pos + 4] = 4;              // section number
    put_u16(msg + pos + 5, 0);     // number of coordinate values after template
    put_u16(msg + pos + 7, 0);     // product definition template number (4.0)
    // Remaining template bytes left zero (parameter category/number etc).
    pos += sect4Len;
    (void)sect4Off;

    // ---- Section 5 (Data Representation) ----
    // Template 5.0 (simple packing), length 21 is standard.
    size_t sect5Off = pos;
    uint32_t sect5Len = 21;
    put_u32(msg + pos, sect5Len);  // length
    msg[pos + 4] = 5;              // section number
    // Number of data points where bitmap applies == ndpts.
    // Make it match ngrdpts so g2_getfld allocates consistently.
    put_u32(msg + pos + 5, ngrdpts);
    put_u16(msg + pos + 9, 0);     // data representation template number (5.0)
    // Reference value (4 bytes IEEE) octets 12-15 -> 0.0
    put_u32(msg + pos + 11, 0);
    put_u16(msg + pos + 15, 0);    // binary scale factor E
    put_u16(msg + pos + 17, 0);    // decimal scale factor D
    msg[pos + 19] = 8;             // number of bits per value (nbits)
    msg[pos + 20] = 0;             // type of original field values
    pos += sect5Len;
    (void)sect5Off;

    // ---- Section 6 (Bit-Map) ----
    // This is the H5 target. indicator == 0 => bitmap present inside section.
    // g2_unpack6 then calls gbits for ngpts (== ngrdpts) bits. We deliberately
    // make the section's declared length SHORT relative to ngrdpts/8, so the
    // packed-bit read overruns the heap buffer.
    size_t sect6Off = pos;
    // Payload length is fuzzer owned (bmBytes). Header is 6 octets:
    //   length(4) section-number(1) bitmap-indicator(1), then bmBytes of map.
    uint32_t sect6Len = 6 + bmBytes;
    put_u32(msg + pos, sect6Len);  // length (may be inconsistent with ngpts)
    msg[pos + 4] = 6;              // section number
    msg[pos + 5] = bmIndicator;    // 0 => bitmap present (the overrun branch)
    // Fill bitmap payload from fuzz bytes (cycling) so mutations matter.
    for (uint32_t i = 0; i < bmBytes; i++)
    {
        unsigned char b = (size > 8) ? data[8 + (i % (size - 8))] : 0xFF;
        msg[pos + 6 + i] = b;
    }
    pos += sect6Len;
    (void)sect6Off;

    // ---- Section 7 (Data) ----
    // Provide a small data section. Length header + section number.
    // Keep it short so simunpack/gbits also has little to read; the main
    // target is section 6, but a short section 7 keeps the message compact.
    size_t sect7Off = pos;
    uint32_t sect7DataBytes = 4;
    uint32_t sect7Len = 5 + sect7DataBytes;
    put_u32(msg + pos, sect7Len);  // length
    msg[pos + 4] = 7;              // section number
    for (uint32_t i = 0; i < sect7DataBytes; i++)
        msg[pos + 5 + i] = 0;
    pos += sect7Len;
    (void)sect7Off;

    // ---- Section 8 (End) ----
    memcpy(msg + pos, "7777", 4);
    pos += 4;

    // Fill section 0 total length (8-byte big-endian; low 4 bytes suffice).
    put_u32(msg + totalLenOff, 0);
    put_u32(msg + totalLenOff + 4, (uint32_t)pos);

    // ---- Drive the GRIB driver over the in-memory message ----
    const char *fname = "/vsimem/grib_h5_test.grib2";
    VSILFILE *fp = VSIFileFromMemBuffer(
        fname, reinterpret_cast<GByte *>(msg), (vsi_l_offset)pos, FALSE);
    if (!fp)
    {
        free(msg);
        return 0;
    }
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    // Route in through GDALOpenEx (the same entry the reference target uses).
    GDALDatasetH hDS = NULL;
    const char *drivers[] = { "GRIB", NULL };
    try
    {
        hDS = GDALOpenEx(fname, GDAL_OF_RASTER, drivers, NULL, NULL);
    }
    catch (...)
    {
        CPLPopErrorHandler();
        VSIUnlink(fname);
        free(msg);
        return 0;
    }

    if (hDS)
    {
        // Drive a band read as well: this exercises GRIBRasterBand::LoadData
        // (the OTHER caller of ReadGribData), opening a second route into the
        // same g2_getfld/g2_unpack6 chain for the requested subgrid.
        try
        {
            int nBands = GDALGetRasterCount(hDS);
            for (int b = 1; b <= nBands && b <= 2; b++)
            {
                GDALRasterBandH hBand = GDALGetRasterBand(hDS, b);
                if (!hBand)
                    continue;
                int nXSize = GDALGetRasterBandXSize(hBand);
                int nYSize = GDALGetRasterBandYSize(hBand);
                if (nXSize <= 0 || nYSize <= 0)
                    continue;
                // Cap to keep per-input work small.
                int rx = nXSize > 64 ? 64 : nXSize;
                int ry = nYSize > 64 ? 64 : nYSize;
                double *buf = (double *)VSIMalloc((size_t)rx * ry * sizeof(double));
                if (buf)
                {
                    GDALRasterIO(hBand, GF_Read, 0, 0, rx, ry, buf,
                                 rx, ry, GDT_Float64, 0, 0);
                    VSIFree(buf);
                }
            }
        }
        catch (...)
        {
            // fall through to cleanup
        }
        GDALClose(hDS);
    }

    CPLPopErrorHandler();
    VSIUnlink(fname);
    free(msg);
    return 0;
}