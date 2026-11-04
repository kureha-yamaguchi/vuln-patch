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

// ---- small helpers to emit big-endian integers into a byte vector ----
static void put_u8(std::vector<uint8_t> &v, uint8_t x) { v.push_back(x); }
static void put_u16(std::vector<uint8_t> &v, uint32_t x) {
    v.push_back((x >> 8) & 0xFF);
    v.push_back(x & 0xFF);
}
static void put_u32(std::vector<uint8_t> &v, uint32_t x) {
    v.push_back((x >> 24) & 0xFF);
    v.push_back((x >> 16) & 0xFF);
    v.push_back((x >> 8) & 0xFF);
    v.push_back(x & 0xFF);
}

static bool g_init = false;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (!g_init)
    {
        CPLSetConfigOption("CPL_TMPDIR", "/tmp");
        CPLSetConfigOption("GRIB_NORMALIZE_UNITS", "YES");
        GDALAllRegister();
        g_init = true;
    }

    // Need a few control bytes. These fields are what the g2_unpack6 /
    // simunpack path depends on: ndpts (from Section 3) and the Section 6
    // length / bitmap indicator. Let the fuzzer own them fully.
    if (size < 8)
        return 0;

    // Carve the controlling fields explicitly from the front of the input;
    // do NOT clamp them to "safe" values -- the overflow depends on ndpts
    // being larger than the actual Section 6 / Section 7 bytes present.
    //
    // ndpts: number of grid points, driven by the Nx/Ny of Section 3.
    // We derive a 16-bit Nx and Ny so ndpts = Nx*Ny can grow large while
    // Section 6 (bitmap) and Section 7 (data) are kept short.
    uint32_t nx = ((uint32_t)data[0] << 8) | data[1];
    uint32_t ny = ((uint32_t)data[2] << 8) | data[3];
    if (nx == 0) nx = 1;
    if (ny == 0) ny = 1;

    // bitmap indicator: 0 => bitmap present and included in this section.
    // The fuzzer can also set 255 (no bitmap) or an indefined value.
    uint8_t bmapIndicator = data[4];

    // number of raw bitmap payload bytes we actually splice in (kept small
    // on purpose so ndpts bits overruns it), plus which DRS template to use.
    uint32_t bmapPayloadLen = data[5];           // 0..255 real bytes
    uint8_t  nbits = data[6];                     // bits-per-value in DRS 5.0
    uint8_t  idrsnum = data[7];                   // data representation tmpl #

    const uint8_t *payload = data + 8;
    size_t payloadLen = size - 8;

    // ---- Build a GRIB2 message in memory ----
    std::vector<uint8_t> msg;

    // Section 0 (Indicator Section) - 16 bytes. "GRIB", reserved, discipline,
    // edition=2, total length (filled in later).
    msg.push_back('G'); msg.push_back('R'); msg.push_back('I'); msg.push_back('B');
    put_u16(msg, 0);          // reserved
    put_u8(msg, 0);           // discipline (meteorological)
    put_u8(msg, 2);           // edition number = 2
    size_t totalLenPos = msg.size();
    put_u32(msg, 0);          // total length high 32 (we'll use low 32 only)
    put_u32(msg, 0);          // total length low 32 - patched later

    // Section 1 (Identification Section)
    {
        std::vector<uint8_t> s1;
        put_u32(s1, 0);        // length placeholder
        put_u8(s1, 1);         // section number
        put_u16(s1, 7);        // originating centre
        put_u16(s1, 0);        // sub-centre
        put_u8(s1, 2);         // master tables version
        put_u8(s1, 1);         // local tables version
        put_u8(s1, 1);         // significance of reference time
        put_u16(s1, 2014);     // year
        put_u8(s1, 6);         // month
        put_u8(s1, 20);        // day
        put_u8(s1, 6);         // hour
        put_u8(s1, 0);         // minute
        put_u8(s1, 0);         // second
        put_u8(s1, 0);         // production status
        put_u8(s1, 1);         // type of data
        uint32_t L = (uint32_t)s1.size();
        s1[0] = (L >> 24) & 0xFF; s1[1] = (L >> 16) & 0xFF;
        s1[2] = (L >> 8) & 0xFF;  s1[3] = L & 0xFF;
        msg.insert(msg.end(), s1.begin(), s1.end());
    }

    // Section 3 (Grid Definition Section) - template 3.0 (lat/lon),
    // carrying Nx/Ny so that ndpts = Nx*Ny is driven by the fuzzer.
    uint32_t ndpts = nx * ny;
    {
        std::vector<uint8_t> s3;
        put_u32(s3, 0);        // length placeholder
        put_u8(s3, 3);         // section number
        put_u8(s3, 0);         // source of grid definition
        put_u32(s3, ndpts);    // number of data points
        put_u8(s3, 0);         // number of octets for optional list
        put_u8(s3, 0);         // interpretation of list
        put_u16(s3, 0);        // grid definition template number = 3.0
        // Template 3.0 body (lat/lon). We fill Ni (Nx) and Nj (Ny)
        // at the standard offsets. The template is fixed-length (72 bytes);
        // provide a zero-filled template then overwrite Ni/Nj.
        size_t tmplStart = s3.size();
        for (int i = 0; i < 72; i++) put_u8(s3, 0);
        // In GDT 3.0: Ni at octets 31-34 (0-based offset 30 within template),
        // Nj at octets 35-38. The template body here begins right after the
        // template-number field.
        // Octet numbering for the section: 1..14 header, template starts at 15.
        // Within our s3 vector, header is 14 bytes, template starts at index 14.
        // Ni is at section octet 31 => index 30; Nj at octet 35 => index 34.
        if (s3.size() >= 38)
        {
            s3[30] = (nx >> 24) & 0xFF; s3[31] = (nx >> 16) & 0xFF;
            s3[32] = (nx >> 8) & 0xFF;  s3[33] = nx & 0xFF;
            s3[34] = (ny >> 24) & 0xFF; s3[35] = (ny >> 16) & 0xFF;
            s3[36] = (ny >> 8) & 0xFF;  s3[37] = ny & 0xFF;
        }
        uint32_t L = (uint32_t)s3.size();
        s3[0] = (L >> 24) & 0xFF; s3[1] = (L >> 16) & 0xFF;
        s3[2] = (L >> 8) & 0xFF;  s3[3] = L & 0xFF;
        (void)tmplStart;
        msg.insert(msg.end(), s3.begin(), s3.end());
    }

    // Section 4 (Product Definition Section) - template 4.0, minimal.
    {
        std::vector<uint8_t> s4;
        put_u32(s4, 0);        // length placeholder
        put_u8(s4, 4);         // section number
        put_u16(s4, 0);        // number of coordinate values
        put_u16(s4, 0);        // product definition template number = 4.0
        // Template 4.0 body (34 bytes), zero-filled.
        for (int i = 0; i < 34; i++) put_u8(s4, 0);
        uint32_t L = (uint32_t)s4.size();
        s4[0] = (L >> 24) & 0xFF; s4[1] = (L >> 16) & 0xFF;
        s4[2] = (L >> 8) & 0xFF;  s4[3] = L & 0xFF;
        msg.insert(msg.end(), s4.begin(), s4.end());
    }

    // Section 5 (Data Representation Section) - DRS template selected by
    // idrsnum; for the simple-packing / bitmap-expansion path we populate
    // DRT 5.0 fields (ndpts, template number, ref value, bin/dec scale,
    // bits-per-value). ndpts here is the number of *present* values, which
    // after bitmap expansion can differ, but we mirror ndpts to drive decode.
    {
        std::vector<uint8_t> s5;
        put_u32(s5, 0);        // length placeholder
        put_u8(s5, 5);         // section number
        put_u32(s5, ndpts);    // number of data points
        put_u16(s5, idrsnum);  // data representation template number
        // DRT 5.0 body (minimum): reference (4), binary scale (2),
        // decimal scale (2), nbits (1), type of original field (1).
        put_u32(s5, 0);        // reference value (IEEE)
        put_u16(s5, 0);        // binary scale factor
        put_u16(s5, 0);        // decimal scale factor
        put_u8(s5, nbits);     // number of bits per value (idrstmpl[3])
        put_u8(s5, 0);         // type of original field values
        uint32_t L = (uint32_t)s5.size();
        s5[0] = (L >> 24) & 0xFF; s5[1] = (L >> 16) & 0xFF;
        s5[2] = (L >> 8) & 0xFF;  s5[3] = L & 0xFF;
        msg.insert(msg.end(), s5.begin(), s5.end());
    }

    // Section 6 (Bit-Map Section) - THE TARGET. Indicator != 255 means a
    // bitmap is present and g2_unpack6 will call gbits to extract ndpts bits
    // from the bitmap bytes. We provide only a short payload, so if ndpts is
    // large gbits reads past the Section 6 / message buffer.
    {
        std::vector<uint8_t> s6;
        put_u32(s6, 0);        // length placeholder
        put_u8(s6, 6);         // section number
        put_u8(s6, bmapIndicator); // bit-map indicator (0 => present here)

        // Splice in a short bitmap payload taken from the fuzz bytes.
        size_t want = bmapPayloadLen;
        if (want > payloadLen) want = payloadLen;
        for (size_t i = 0; i < want; i++)
            put_u8(s6, payload[i]);

        uint32_t L = (uint32_t)s6.size();
        s6[0] = (L >> 24) & 0xFF; s6[1] = (L >> 16) & 0xFF;
        s6[2] = (L >> 8) & 0xFF;  s6[3] = L & 0xFF;
        msg.insert(msg.end(), s6.begin(), s6.end());
    }

    // Section 7 (Data Section) - also short; both the bitmap unpack and the
    // subsequent simple/complex data unpack share the same unchecked
    // length-vs-ndpts assumption.
    {
        std::vector<uint8_t> s7;
        put_u32(s7, 0);        // length placeholder
        put_u8(s7, 7);         // section number
        // short data payload from remaining fuzz bytes
        size_t off = bmapPayloadLen;
        if (off > payloadLen) off = payloadLen;
        size_t rem = payloadLen - off;
        if (rem > 64) rem = 64;
        for (size_t i = 0; i < rem; i++)
            put_u8(s7, payload[off + i]);
        uint32_t L = (uint32_t)s7.size();
        s7[0] = (L >> 24) & 0xFF; s7[1] = (L >> 16) & 0xFF;
        s7[2] = (L >> 8) & 0xFF;  s7[3] = L & 0xFF;
        msg.insert(msg.end(), s7.begin(), s7.end());
    }

    // Section 8 (End Section) "7777"
    msg.push_back('7'); msg.push_back('7'); msg.push_back('7'); msg.push_back('7');

    // Patch total message length (low 32 bits of the 64-bit field).
    uint32_t total = (uint32_t)msg.size();
    msg[totalLenPos + 4] = (total >> 24) & 0xFF;
    msg[totalLenPos + 5] = (total >> 16) & 0xFF;
    msg[totalLenPos + 6] = (total >> 8) & 0xFF;
    msg[totalLenPos + 7] = total & 0xFF;

    // ---- Hand the constructed message to the real GDAL GRIB driver ----
    const char *fname = "/vsimem/grib_s6_test.grb2";
    VSILFILE *fp = VSIFileFromMemBuffer(
        fname, reinterpret_cast<GByte *>(msg.data()),
        static_cast<vsi_l_offset>(msg.size()), FALSE);
    if (fp)
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    const char *const allowed[] = { "GRIB", nullptr };
    GDALDatasetH hDS = GDALOpenEx(fname, GDAL_OF_RASTER | GDAL_OF_READONLY,
                                  allowed, nullptr, nullptr);

    if (hDS)
    {
        // Drive the band read path too (GRIBRasterBand::LoadData), which is
        // the *other* caller of ReadGribData -> ReadGrib2Record and reaches
        // the same g2_unpack6/gbits decode for later bands/subgrids.
        int nBands = GDALGetRasterCount(hDS);
        for (int b = 1; b <= nBands && b <= 4; b++)
        {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, b);
            if (!hBand)
                continue;
            int xs = GDALGetRasterBandXSize(hBand);
            int ys = GDALGetRasterBandYSize(hBand);
            if (xs > 0 && ys > 0)
            {
                // Read a 1x1 pixel; this triggers LoadData -> decode.
                double v = 0.0;
                GDALRasterIO(hBand, GF_Read, 0, 0, 1, 1, &v, 1, 1,
                             GDT_Float64, 0, 0);
            }
        }
        GDALClose(hDS);
    }

    CPLPopErrorHandler();
    VSIUnlink(fname);

    return 0;
}