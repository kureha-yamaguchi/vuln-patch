#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "gdal.h"
#include "gdal_priv.h"
#include "cpl_conv.h"
#include "cpl_error.h"
#include "cpl_vsi.h"
#include "cpl_string.h"

// H3: pngunpack route.
//
// The original crash reaches gbits via the DRT 5.0 simple-packing branch of
// g2_unpack7 (simunpack). This harness opens a DIFFERENT route into the same
// gbits-overrun region by building a GRIB2 message whose Section 5 selects a
// PNG data-representation template (idrsnum 40/41). g2_unpack7 then dispatches
// to pngunpack instead of simunpack. pngunpack decodes a PNG image from
// Section 7 and calls gbits over the decoded buffer with counts derived from
// ndpts and idrstmpl, making the same unchecked-length assumption on a path
// the simple-packing fix would not cover.
//
// We also drive a NEW public entry path: after Open, we iterate the raster
// bands and force a block read (GDALReadBlock / GRIBRasterBand::LoadData),
// which is a second caller of ReadGribData distinct from the Open-time first
// band read.
//
// Container is built in-harness so the fuzzer starts "inside" the PNG dialect;
// fuzz bytes own the DRS template fields, ndpts, the Section 7 PNG blob, and
// the various section length fields. None of those are clamped to safe values.

static void put_u16(std::vector<uint8_t> &v, uint16_t x) {
    v.push_back((x >> 8) & 0xff);
    v.push_back(x & 0xff);
}
static void put_u32(std::vector<uint8_t> &v, uint32_t x) {
    v.push_back((x >> 24) & 0xff);
    v.push_back((x >> 16) & 0xff);
    v.push_back((x >> 8) & 0xff);
    v.push_back(x & 0xff);
}

static void set_u32(std::vector<uint8_t> &v, size_t off, uint32_t x) {
    if (off + 4 > v.size()) return;
    v[off + 0] = (x >> 24) & 0xff;
    v[off + 1] = (x >> 16) & 0xff;
    v[off + 2] = (x >> 8) & 0xff;
    v[off + 3] = x & 0xff;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static bool inited = false;
    if (!inited) {
        GDALAllRegister();
        CPLSetConfigOption("CPL_TMPDIR", "/tmp");
        inited = true;
    }

    // Need a handful of bytes to carve the controlling fields.
    if (size < 24)
        return 0;

    // Carve controlling fields from the fuzz input. Give the fuzzer the full
    // range for ndpts, nbits, template number and the section lengths.
    size_t p = 0;
    uint16_t ndpts16   = (uint16_t)((data[p] << 8) | data[p + 1]); p += 2;
    uint8_t  nbits     = data[p++];                 // idrstmpl[3] bits/value
    uint8_t  drtSel    = data[p++];                 // selects 40 vs 41
    uint16_t lensec7off= (uint16_t)((data[p] << 8) | data[p + 1]); p += 2;
    uint8_t  nx        = data[p++];                 // grid Nx
    uint8_t  ny        = data[p++];                 // grid Ny
    // The remainder is used as the raw Section 7 (PNG) payload.
    const uint8_t *payload = data + p;
    size_t payloadLen = size - p;

    uint32_t ndpts = ndpts16;
    if (ndpts == 0)
        ndpts = (uint32_t)nx * (uint32_t)ny;
    if (ndpts == 0)
        ndpts = 1;

    // idrsnum: 40 (JPEG2000/grib1 PNG legacy) or 41 (PNG). The PNG branch is
    // reached for 40000/40 and 41.
    g2_int_unused:
    ;

    std::vector<uint8_t> msg;

    // ---- Section 0: Indicator Section ----
    msg.push_back('G'); msg.push_back('R'); msg.push_back('I'); msg.push_back('B');
    msg.push_back(0); msg.push_back(0);   // reserved
    msg.push_back(0);                     // discipline
    msg.push_back(2);                     // edition 2
    // total length placeholder (8 bytes big-endian)
    size_t totalLenOff = msg.size();
    put_u32(msg, 0);
    put_u32(msg, 0);

    // ---- Section 1: Identification ----
    {
        std::vector<uint8_t> s;
        put_u32(s, 0);     // length placeholder
        s.push_back(1);    // section number
        put_u16(s, 7);     // originating centre
        put_u16(s, 0);     // subcentre
        s.push_back(2);    // master tables version
        s.push_back(1);    // local tables version
        s.push_back(1);    // significance of ref time
        put_u16(s, 2022);  // year
        s.push_back(6);    // month
        s.push_back(20);   // day
        s.push_back(6);    // hour
        s.push_back(0);    // minute
        s.push_back(0);    // second
        s.push_back(0);    // production status
        s.push_back(1);    // type of data
        set_u32(s, 0, (uint32_t)s.size());
        msg.insert(msg.end(), s.begin(), s.end());
    }

    // ---- Section 3: Grid Definition (template 3.0, lat/lon) ----
    {
        std::vector<uint8_t> s;
        put_u32(s, 0);          // length placeholder
        s.push_back(3);         // section number
        s.push_back(0);         // source of grid def
        put_u32(s, ndpts);      // number of data points
        s.push_back(0);         // num octets for optional list
        s.push_back(0);         // interpretation of list
        put_u16(s, 0);          // grid definition template number = 0 (lat/lon)
        // GDT 3.0 body (enough fields for g2_unpack3 to parse template 0)
        s.push_back(6);         // shape of earth
        s.push_back(0xff);      // scale factor radius
        put_u32(s, 0xffffffff); // scaled value radius
        s.push_back(0xff);      // scale factor major
        put_u32(s, 0xffffffff); // scaled value major
        s.push_back(0xff);      // scale factor minor
        put_u32(s, 0xffffffff); // scaled value minor
        put_u32(s, nx ? nx : 1);// Ni
        put_u32(s, ny ? ny : 1);// Nj
        put_u32(s, 0);          // basic angle
        put_u32(s, 0xffffffff); // subdivisions
        put_u32(s, 0);          // La1
        put_u32(s, 0);          // Lo1
        s.push_back(0x30);      // resolution and component flags
        put_u32(s, 1000000);    // La2
        put_u32(s, 1000000);    // Lo2
        put_u32(s, 1000);       // Di
        put_u32(s, 1000);       // Dj
        s.push_back(0);         // scanning mode
        set_u32(s, 0, (uint32_t)s.size());
        msg.insert(msg.end(), s.begin(), s.end());
    }

    // ---- Section 4: Product Definition (template 4.0) ----
    {
        std::vector<uint8_t> s;
        put_u32(s, 0);          // length placeholder
        s.push_back(4);         // section number
        put_u16(s, 0);          // num coordinate values
        put_u16(s, 0);          // product definition template number = 0
        // PDT 4.0 body
        s.push_back(0);         // param category
        s.push_back(0);         // param number
        s.push_back(2);         // type of generating process
        s.push_back(0);         // background process
        s.push_back(0);         // analysis/forecast process
        put_u16(s, 0);          // hours after ref time
        s.push_back(0);         // minutes after ref time
        s.push_back(1);         // indicator of unit of time range
        put_u32(s, 0);          // forecast time
        s.push_back(1);         // type of first fixed surface
        s.push_back(0);         // scale factor first surface
        put_u32(s, 0);          // scaled value first surface
        s.push_back(0xff);      // type of second fixed surface
        s.push_back(0xff);      // scale factor second surface
        put_u32(s, 0xffffffff); // scaled value second surface
        set_u32(s, 0, (uint32_t)s.size());
        msg.insert(msg.end(), s.begin(), s.end());
    }

    // ---- Section 5: Data Representation (PNG template 5.41 / 5.40) ----
    {
        std::vector<uint8_t> s;
        put_u32(s, 0);          // length placeholder
        s.push_back(5);         // section number
        put_u32(s, ndpts);      // number of data points
        // Data representation template number: 41 (PNG) unless drtSel bit says 40.
        uint16_t drt = (drtSel & 1) ? 40 : 41;
        put_u16(s, drt);
        // DRT 5.41/5.40 body: reference value (ieee float), binary scale,
        // decimal scale, bits/value, type of original field, bit depth.
        put_u32(s, 0);          // reference value (IEEE 0.0)
        put_u16(s, 0);          // binary scale factor
        put_u16(s, 0);          // decimal scale factor
        s.push_back(nbits);     // number of bits (idrstmpl[3]) -- fuzzer owned
        s.push_back(0);         // type of original field values
        set_u32(s, 0, (uint32_t)s.size());
        msg.insert(msg.end(), s.begin(), s.end());
    }

    // ---- Section 6: Bitmap (no bitmap) ----
    {
        std::vector<uint8_t> s;
        put_u32(s, 0);          // length placeholder
        s.push_back(6);         // section number
        s.push_back(255);       // bitmap indicator (no bitmap)
        set_u32(s, 0, (uint32_t)s.size());
        msg.insert(msg.end(), s.begin(), s.end());
    }

    // ---- Section 7: Data Section (PNG blob -- fuzzer owned, short/malformed) ----
    {
        std::vector<uint8_t> s;
        put_u32(s, 0);          // length placeholder
        s.push_back(7);         // section number
        // splice fuzz payload as the PNG-compressed data; this is intentionally
        // allowed to be short / malformed so pngunpack's gbits calls see
        // template-derived counts that exceed the actual buffer.
        s.insert(s.end(), payload, payload + payloadLen);
        // Optionally truncate the declared section length so that the declared
        // length disagrees with the contents (drives the length mismatch).
        uint32_t declaredLen = (uint32_t)s.size();
        if (lensec7off != 0) {
            // Use fuzzer control to skew the declared length (can under/overstate).
            declaredLen = lensec7off;
        }
        set_u32(s, 0, declaredLen);
        msg.insert(msg.end(), s.begin(), s.end());
    }

    // ---- Section 8: End ("7777") ----
    msg.push_back('7'); msg.push_back('7'); msg.push_back('7'); msg.push_back('7');

    // Fill total length (low 32 bits of the 8-byte field at offset totalLenOff+4).
    set_u32(msg, totalLenOff, 0);
    set_u32(msg, totalLenOff + 4, (uint32_t)msg.size());

    // Write to an in-memory file and open through the public GDAL API.
    const char *fname = "/vsimem/grib_png_h3.grib2";
    VSILFILE *fp = VSIFileFromMemBuffer(
        fname, reinterpret_cast<GByte *>(msg.data()), msg.size(), FALSE);
    if (fp)
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    GDALDatasetH hDS = GDALOpenEx(fname, GDAL_OF_RASTER, nullptr, nullptr, nullptr);
    if (hDS) {
        int nBands = GDALGetRasterCount(hDS);
        for (int b = 1; b <= nBands; ++b) {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, b);
            if (!hBand)
                continue;
            // Drive the second entry path into ReadGribData: a block read via
            // GRIBRasterBand::LoadData (distinct from the Open-time read).
            int nBXS = 0, nBYS = 0;
            GDALGetBlockSize(hBand, &nBXS, &nBYS);
            if (nBXS > 0 && nBYS > 0) {
                // Read the first block to force LoadData -> ReadGribData ->
                // ReadGrib2Record -> ... -> pngunpack -> gbits.
                void *pBlock = CPLMalloc((size_t)nBXS * (size_t)nBYS * 8);
                if (pBlock) {
                    CPLErr e = GDALReadBlock(hBand, 0, 0, pBlock);
                    (void)e;
                    CPLFree(pBlock);
                }
            }
        }
        GDALClose(hDS);
    }

    CPLPopErrorHandler();
    VSIUnlink(fname);
    return 0;
}