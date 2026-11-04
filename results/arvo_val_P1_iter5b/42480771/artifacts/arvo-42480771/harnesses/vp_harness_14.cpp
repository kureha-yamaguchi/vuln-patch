/******************************************************************************
 * H5 harness: drive GRIB2 section-3 (Grid Definition) decoding into g2_unpack3
 * -> gbits with a malformed / truncated GDT, a route distinct from the simple-
 * packing section-7 PoC. We build the GRIB2 container in-harness and splice
 * the fuzz bytes into the section-3 template fields so the library starts
 * inside the right dialect, then open through GDALOpenEx (the GRIB driver's
 * public entry point) which walks section 0/1/3/... and calls g2_unpack3.
 *
 * We also add a public-API iteration (GDALGetRasterBand + LoadData via
 * GDALRasterIO) distinct from the accepted set's call order, so on the FIXED
 * build the whole thing runs and the fuzzer explores section-3 parsing.
 ****************************************************************************/
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include <unistd.h>

#include "gdal.h"
#include "cpl_conv.h"
#include "cpl_error.h"
#include "cpl_vsi.h"

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#define MEM_FILENAME "/vsimem/grib_h5_test"

static void EnsureInit()
{
    static bool inited = false;
    if (!inited)
    {
        GDALAllRegister();
        CPLSetConfigOption("CPL_TMPDIR", "/tmp");
        inited = true;
    }
}

static void PutU32(std::vector<uint8_t> &v, uint32_t x)
{
    v.push_back((x >> 24) & 0xff);
    v.push_back((x >> 16) & 0xff);
    v.push_back((x >> 8) & 0xff);
    v.push_back(x & 0xff);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    EnsureInit();

    // Carve a few control bytes for the section-3 Grid Definition fields,
    // then treat the remainder as the raw GDT payload that g2_unpack3 will
    // decode with gbits. Give the fuzzer the whole range of these fields.
    if (size < 8)
        return 0;

    // Controlling fields for section 3 / grid definition template:
    const uint8_t gdt_template_hi = data[0];     // GDT number high byte
    const uint8_t gdt_template_lo = data[1];     // GDT number low byte
    // Nx*Ny style total number of grid points -> ndpts used downstream.
    const uint32_t nPoints =
        (static_cast<uint32_t>(data[2]) << 24) |
        (static_cast<uint32_t>(data[3]) << 16) |
        (static_cast<uint32_t>(data[4]) << 8) |
        (static_cast<uint32_t>(data[5]));
    const uint8_t src_grid_def = data[6];        // source of grid definition
    const uint8_t oct_per_opt = data[7];         // octets per optional entry

    const uint8_t *payload = data + 8;
    size_t payloadLen = size - 8;

    // ---- Build a minimal GRIB2 message with a (possibly short) section 3 ----
    std::vector<uint8_t> msg;

    // Section 0: "GRIB" + reserved(2) + discipline + edition(2) + totalLen(8)
    // We'll patch total length after assembly.
    msg.push_back('G'); msg.push_back('R'); msg.push_back('I'); msg.push_back('B');
    msg.push_back(0x00); msg.push_back(0x00);     // reserved
    msg.push_back(0x00);                          // discipline 0 (meteorological)
    msg.push_back(0x02);                          // edition 2
    size_t totalLenPos = msg.size();
    for (int i = 0; i < 8; ++i) msg.push_back(0x00); // 8-byte total length placeholder

    // Section 1 (Identification): length(4)=21, secnum(1)=1, then 16 bytes
    {
        std::vector<uint8_t> s1;
        PutU32(s1, 21);
        s1.push_back(1);                          // section number 1
        // centre(2), subcentre(2), mastertab(1), localtab(1), sigref(1),
        // year(2), month(1), day(1), hour(1), minute(1), second(1),
        // prodstatus(1), datatype(1)  => 16 bytes
        static const uint8_t ident[16] = {
            0x00,0x07, 0x00,0x00, 0x02, 0x01, 0x01,
            0x07,0xde, 0x06, 0x14, 0x06, 0x00, 0x00, 0x00, 0x01
        };
        s1.insert(s1.end(), ident, ident + 16);
        // s1.size() should be 21
        msg.insert(msg.end(), s1.begin(), s1.end());
    }

    // Section 3 (Grid Definition) — this is the H5 target.
    // Layout per GRIB2:
    //   length(4), secnum(1)=3, srcGridDef(1), numDataPoints(4),
    //   numOctOptList(1), interpListOpt(1), gridDefTemplateNum(2),
    //   [grid definition template entries ...] [optional list ...]
    //
    // We DELIBERATELY let the declared length / template number diverge from
    // the actual bytes available so g2_unpack3's gbits over-reads a short
    // template. The fuzzer owns the template number and the point count.
    {
        std::vector<uint8_t> s3;
        // fixed header part = 4 + 1 + 1 + 4 + 1 + 1 + 2 = 14 bytes before template
        const size_t headerBytes = 14;
        // template body comes from the fuzz payload directly.
        size_t bodyBytes = payloadLen;

        // Declared section length: use a value derived partly from fuzz so it
        // can be larger than the actual bytes present (triggering over-read),
        // but keep it a plausible 4-byte big-endian number.
        uint32_t declaredLen =
            static_cast<uint32_t>(headerBytes + bodyBytes);
        // Let the oct_per_opt byte nudge the declared length upward so the
        // library believes more octets exist than we actually supply.
        declaredLen += static_cast<uint32_t>(oct_per_opt) * 4u;

        PutU32(s3, declaredLen);
        s3.push_back(3);                          // section number 3
        s3.push_back(src_grid_def);               // source of grid definition
        PutU32(s3, nPoints);                      // number of data points
        s3.push_back(oct_per_opt);                // num octets for optional list
        s3.push_back(0x00);                       // interpretation of list
        s3.push_back(gdt_template_hi);            // grid def template number hi
        s3.push_back(gdt_template_lo);            // grid def template number lo
        // template body: raw fuzz bytes (possibly fewer than template needs)
        s3.insert(s3.end(), payload, payload + bodyBytes);
        msg.insert(msg.end(), s3.begin(), s3.end());
    }

    // Section 4 (Product Definition) — minimal, template 0 with no entries.
    {
        std::vector<uint8_t> s4;
        PutU32(s4, 9 + 2 + 4);        // length placeholder-ish
        s4.push_back(4);             // section number
        s4.push_back(0x00); s4.push_back(0x00); // num coord values after template
        s4.push_back(0x00); s4.push_back(0x00); // product definition template num (0)
        s4.push_back(0x00); s4.push_back(0x00); // a couple template bytes
        s4.push_back(0x00); s4.push_back(0x00);
        // fix declared length to actual
        uint32_t L = static_cast<uint32_t>(s4.size());
        s4[0] = (L >> 24) & 0xff; s4[1] = (L >> 16) & 0xff;
        s4[2] = (L >> 8) & 0xff;  s4[3] = L & 0xff;
        msg.insert(msg.end(), s4.begin(), s4.end());
    }

    // Section 5 (Data Representation) — simple packing, minimal.
    {
        std::vector<uint8_t> s5;
        PutU32(s5, 0); // placeholder
        s5.push_back(5);             // section number
        PutU32(s5, nPoints);         // number of data points
        s5.push_back(0x00); s5.push_back(0x00); // DRT number 0 (simple)
        // DRT 5.0 template: refval(4), binscale(2), decscale(2), nbits(1), type(1)
        s5.push_back(0x00); s5.push_back(0x00); s5.push_back(0x00); s5.push_back(0x00);
        s5.push_back(0x00); s5.push_back(0x00);
        s5.push_back(0x00); s5.push_back(0x00);
        s5.push_back(0x08);          // nbits
        s5.push_back(0x00);          // type
        uint32_t L = static_cast<uint32_t>(s5.size());
        s5[0] = (L >> 24) & 0xff; s5[1] = (L >> 16) & 0xff;
        s5[2] = (L >> 8) & 0xff;  s5[3] = L & 0xff;
        msg.insert(msg.end(), s5.begin(), s5.end());
    }

    // Section 6 (Bit-Map) — no bitmap.
    {
        std::vector<uint8_t> s6;
        PutU32(s6, 6);  // length 6
        s6.push_back(6);     // section number
        s6.push_back(0xff);  // bit map indicator: 255 = no bitmap
        msg.insert(msg.end(), s6.begin(), s6.end());
    }

    // Section 7 (Data) — minimal / short so simple unpack path is benign here;
    // the interesting over-read is upstream in section 3.
    {
        std::vector<uint8_t> s7;
        PutU32(s7, 6);  // length 6 (header 5 + 1 data byte)
        s7.push_back(7);     // section number
        s7.push_back(0x00);  // one data byte
        msg.insert(msg.end(), s7.begin(), s7.end());
    }

    // Section 8 (End) — "7777"
    msg.push_back('7'); msg.push_back('7'); msg.push_back('7'); msg.push_back('7');

    // Patch total message length (section 0 bytes 8..15).
    {
        uint64_t total = msg.size();
        for (int i = 0; i < 8; ++i)
            msg[totalLenPos + i] =
                static_cast<uint8_t>((total >> (8 * (7 - i))) & 0xff);
    }

    // ---- Hand the assembled message to the GRIB driver via public API ----
    VSILFILE *fp = VSIFileFromMemBuffer(
        MEM_FILENAME,
        reinterpret_cast<GByte *>(msg.data()),
        static_cast<vsi_l_offset>(msg.size()),
        FALSE);
    if (fp)
        VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    const char *allowed[] = { "GRIB", nullptr };
    GDALDatasetH hDS = GDALOpenEx(MEM_FILENAME, GDAL_OF_RASTER,
                                  allowed, nullptr, nullptr);

    if (hDS)
    {
        // Distinct call order: iterate bands and force a read, driving
        // LoadData / ReadGribData again through the opened dataset.
        int nBands = GDALGetRasterCount(hDS);
        for (int b = 1; b <= nBands && b <= 4; ++b)
        {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, b);
            if (!hBand)
                continue;
            int nXSize = GDALGetRasterBandXSize(hBand);
            int nYSize = GDALGetRasterBandYSize(hBand);
            if (nXSize > 0 && nYSize > 0 &&
                (int64_t)nXSize * nYSize < 1 << 20)
            {
                std::vector<double> buf(
                    static_cast<size_t>(nXSize) * 1);
                GDALRasterIO(hBand, GF_Read, 0, 0, nXSize, 1,
                             buf.data(), nXSize, 1, GDT_Float64, 0, 0);
            }
        }
        GDALClose(hDS);
    }

    CPLPopErrorHandler();
    VSIUnlink(MEM_FILENAME);
    return 0;
}