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

// Build a GRIB2 message whose section 3 (Grid Definition Section) declares a
// grid-definition-template that needs more octets than are present / than the
// section length allows, driving g2_unpack3 -> gbits past the buffer end.
//
// Route: GDALOpenEx -> GRIBDataset::Open -> ReadGribData -> ReadGrib2Record
//        -> unpk_g2ncep -> g2_getfld -> g2_unpack3 -> gbits
//
// We keep the PoC's bytes-to-API mapping: the raw (data,size) is written into
// an in-memory file and handed to GDALOpenEx exactly like the reference harness
// does for its generic open; but we SPLICE the fuzzed bytes into the section-3
// fields so the fuzzer starts inside the GRIB2/section-3 dialect.

static void put_be32(std::vector<uint8_t> &v, uint32_t x) {
    v.push_back((x >> 24) & 0xff);
    v.push_back((x >> 16) & 0xff);
    v.push_back((x >> 8) & 0xff);
    v.push_back(x & 0xff);
}

static void put_be16(std::vector<uint8_t> &v, uint16_t x) {
    v.push_back((x >> 8) & 0xff);
    v.push_back(x & 0xff);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static bool inited = false;
    if (!inited) {
        GDALAllRegister();
        CPLSetConfigOption("CPL_TMPDIR", "/tmp");
        inited = true;
    }

    // Need a handful of control bytes to carve the section-3 fields.
    if (size < 16)
        return 0;

    // --- Carve controlling fields from the fuzz bytes (unclamped) ---
    // Grid Definition Template number (section 3, octets 13-14).
    uint16_t gdtnum   = (uint16_t)((data[0] << 8) | data[1]);
    // Number of grid points along X and Y (octets of template 3.0 et al.);
    // these feed nd2x3 = Nx*Ny = ndpts further down the chain.
    uint32_t nx       = ((uint32_t)data[2] << 24) | ((uint32_t)data[3] << 16) |
                        ((uint32_t)data[4] << 8)  | (uint32_t)data[5];
    uint32_t ny       = ((uint32_t)data[6] << 24) | ((uint32_t)data[7] << 16) |
                        ((uint32_t)data[8] << 8)  | (uint32_t)data[9];
    // Declared length of section 3 — fuzzer owns this so it can lie about the
    // true number of template octets present (short vs. long).
    uint16_t sec3len_override = (uint16_t)((data[10] << 8) | data[11]);
    uint8_t  numV     = data[12];   // number of data points octet source
    uint8_t  nros     = data[13];   // "number of octets for optional list"
    uint8_t  interp   = data[14];   // interpretation of list of numbers
    uint8_t  srctype  = data[15];   // source of grid definition

    // Remaining bytes become the raw template payload the fuzzer can grow/shrink.
    const uint8_t *payload = data + 16;
    size_t payload_len = size - 16;

    std::vector<uint8_t> msg;

    // ---- Section 0 (Indicator Section), 16 octets ----
    msg.push_back('G'); msg.push_back('R'); msg.push_back('I'); msg.push_back('B');
    msg.push_back(0);                 // reserved
    msg.push_back(0);                 // reserved
    msg.push_back(0);                 // discipline
    msg.push_back(2);                 // edition = 2
    // total length (octets 9-16, 8-byte) — patched after assembly.
    for (int i = 0; i < 8; i++) msg.push_back(0);

    // ---- Section 1 (Identification Section) ----
    // Minimal valid section 1: length 21.
    size_t sec1_start = msg.size();
    put_be32(msg, 21);                // length
    msg.push_back(1);                 // section number = 1
    put_be16(msg, 7);                 // originating centre
    put_be16(msg, 0);                 // sub-centre
    msg.push_back(2);                 // master tables version
    msg.push_back(0);                 // local tables version
    msg.push_back(1);                 // significance of ref time
    put_be16(msg, 2018);              // year
    msg.push_back(6);                 // month
    msg.push_back(20);                // day
    msg.push_back(6);                 // hour
    msg.push_back(0);                 // minute
    msg.push_back(0);                 // second
    msg.push_back(0);                 // production status
    msg.push_back(1);                 // type of data
    (void)sec1_start;

    // ---- Section 3 (Grid Definition Section) — the target of this harness ----
    // The real length octets are patched below; sec3len_override is spliced into
    // the *declared* length so the parser can be told the section is longer or
    // shorter than what is physically present, exactly the inconsistency that
    // makes g2_unpack3's gbits over-read.
    size_t sec3_start = msg.size();
    // length placeholder (octets 1-4)
    put_be32(msg, 0);
    msg.push_back(3);                 // section number = 3
    msg.push_back(srctype);           // source of grid definition
    // number of data points (octets 7-10) = Nx*Ny region; use nx*ny-ish value
    put_be32(msg, nx);                // number of grid points
    msg.push_back(nros);              // number of octets for optional list
    msg.push_back(interp);            // interpretation of list of numbers
    // grid definition template number (octets 13-14)
    put_be16(msg, gdtnum);
    // template payload: the fuzzer-owned raw octets that gbits will decode.
    // Also fold ny/numV in so template-derived counts are driven by fuzz data.
    msg.push_back((ny >> 8) & 0xff);
    msg.push_back(ny & 0xff);
    msg.push_back(numV);
    for (size_t i = 0; i < payload_len; i++)
        msg.push_back(payload[i]);

    size_t sec3_real_end = msg.size();
    size_t sec3_real_len = sec3_real_end - sec3_start;

    // Patch section-3 length. Half the time write the true length (so the
    // section parses as consistent but the template still over-runs because the
    // declared template number needs more octets than the fuzz payload has);
    // the other half write the fuzzer-supplied override, creating an explicit
    // length/content mismatch. Decide via a payload byte.
    uint32_t declared3;
    if (payload_len > 0 && (payload[0] & 1))
        declared3 = sec3len_override;          // lie
    else
        declared3 = (uint32_t)sec3_real_len;   // truth (template still may lie)
    msg[sec3_start + 0] = (declared3 >> 24) & 0xff;
    msg[sec3_start + 1] = (declared3 >> 16) & 0xff;
    msg[sec3_start + 2] = (declared3 >> 8) & 0xff;
    msg[sec3_start + 3] = declared3 & 0xff;

    // ---- Section 4 (Product Definition Section) minimal ----
    size_t sec4_start = msg.size();
    put_be32(msg, 0);                 // length placeholder
    msg.push_back(4);                 // section number = 4
    put_be16(msg, 0);                 // number of coordinate values
    put_be16(msg, 0);                 // product definition template number (4.0)
    // PDT 4.0 needs several octets; provide a small body.
    for (int i = 0; i < 25; i++) msg.push_back(0);
    {
        uint32_t len4 = (uint32_t)(msg.size() - sec4_start);
        msg[sec4_start + 0] = (len4 >> 24) & 0xff;
        msg[sec4_start + 1] = (len4 >> 16) & 0xff;
        msg[sec4_start + 2] = (len4 >> 8) & 0xff;
        msg[sec4_start + 3] = len4 & 0xff;
    }

    // ---- Section 5 (Data Representation Section) — simple packing (5.0) ----
    size_t sec5_start = msg.size();
    put_be32(msg, 0);                 // length placeholder
    msg.push_back(5);                 // section number = 5
    put_be32(msg, nx);                // number of data points
    put_be16(msg, 0);                 // data representation template number 5.0
    // DRT 5.0 body: reference(4) binscale(2) decscale(2) nbits(1) type(1)
    put_be32(msg, 0);                 // reference value (IEEE)
    put_be16(msg, 0);                 // binary scale factor
    put_be16(msg, 0);                 // decimal scale factor
    msg.push_back(numV ? numV : 1);   // number of bits per value (fuzz-driven)
    msg.push_back(0);                 // type of original field values
    {
        uint32_t len5 = (uint32_t)(msg.size() - sec5_start);
        msg[sec5_start + 0] = (len5 >> 24) & 0xff;
        msg[sec5_start + 1] = (len5 >> 16) & 0xff;
        msg[sec5_start + 2] = (len5 >> 8) & 0xff;
        msg[sec5_start + 3] = len5 & 0xff;
    }

    // ---- Section 6 (Bit-Map Section) — no bitmap ----
    size_t sec6_start = msg.size();
    put_be32(msg, 6);                 // length = 6
    msg.push_back(6);                 // section number
    msg.push_back(255);               // bit map indicator: no bitmap
    (void)sec6_start;

    // ---- Section 7 (Data Section) — deliberately tiny ----
    size_t sec7_start = msg.size();
    put_be32(msg, 0);                 // length placeholder
    msg.push_back(7);                 // section number
    msg.push_back(0);                 // a single data octet
    {
        uint32_t len7 = (uint32_t)(msg.size() - sec7_start);
        msg[sec7_start + 0] = (len7 >> 24) & 0xff;
        msg[sec7_start + 1] = (len7 >> 16) & 0xff;
        msg[sec7_start + 2] = (len7 >> 8) & 0xff;
        msg[sec7_start + 3] = len7 & 0xff;
    }

    // ---- Section 8 (End Section) ----
    msg.push_back('7'); msg.push_back('7'); msg.push_back('7'); msg.push_back('7');

    // Patch total message length (section 0 octets 9-16, big-endian 8-byte).
    uint64_t total = msg.size();
    for (int i = 0; i < 8; i++)
        msg[8 + i] = (uint8_t)((total >> (8 * (7 - i))) & 0xff);

    // --- Hand the assembled message to the real GDAL open path ---
    const char *fname = "/vsimem/grib_unpack3";
    VSILFILE *fp = VSIFileFromMemBuffer(
        fname, reinterpret_cast<GByte *>(msg.data()), msg.size(), FALSE);
    if (!fp) {
        return 0;
    }
    VSIFCloseL(fp);

    CPLPushErrorHandler(CPLQuietErrorHandler);

    const char *drivers[] = { "GRIB", nullptr };
    GDALDatasetH hDS = GDALOpenEx(fname, GDAL_OF_RASTER, drivers, nullptr, nullptr);

    if (hDS != nullptr) {
        // Force the band read path (ReadGribData / LoadData) if open succeeded,
        // so we traverse the full unpack chain, not just the probe.
        int nBands = GDALGetRasterCount(hDS);
        for (int b = 1; b <= nBands && b <= 4; b++) {
            GDALRasterBandH hBand = GDALGetRasterBand(hDS, b);
            if (!hBand) continue;
            int bx = 0, by = 0;
            GDALGetBlockSize(hBand, &bx, &by);
            if (bx > 0 && by > 0 && (int64_t)bx * by < (1 << 22)) {
                std::vector<double> buf((size_t)bx * by, 0.0);
                GDALRasterIO(hBand, GF_Read, 0, 0, bx, by,
                             buf.data(), bx, by, GDT_Float64, 0, 0);
            }
        }
        GDALClose(hDS);
    }

    CPLPopErrorHandler();
    VSIUnlink(fname);
    return 0;
}