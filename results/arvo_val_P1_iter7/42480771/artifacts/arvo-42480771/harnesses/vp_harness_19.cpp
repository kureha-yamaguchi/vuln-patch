#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

// GRIB2 g2clib public API (C linkage). Declare the entry points we call.
// These are defined in gdal/frmts/grib/degrib18/g2clib-1.0.4/ and linked into
// the GDAL fuzz build. We declare the minimal prototypes we use.
extern "C" {
typedef long g2int;      // matches grib2.h g2int on 64-bit
typedef float g2float;

struct gribfield;        // opaque to us; we only free it via g2_free

g2int g2_info(unsigned char *cgrib, g2int *listsec0, g2int *listsec1,
              g2int *numfields, g2int *numlocal);
g2int g2_getfld(unsigned char *cgrib, g2int ifldnum, g2int unpack,
                g2int expand, gribfield **gfld);
void  g2_free(gribfield *gfld);

// Section 3 unpacker — the H4 target site. Reached internally by g2_getfld,
// but we also exercise it indirectly; declared here for documentation of the
// route (not directly called to avoid building a bespoke offset).
}

// Build a GRIB2 message skeleton in 'out' with controllable Section 3.
// Returns total length, or 0 on failure. The caller provides a buffer large
// enough. We splice fuzz-derived values into the Section 3 GDT number and
// the section-length / template fields so the fuzzer owns the controlling
// state (declared template entry count vs. actual Section 3 bytes).
static size_t BuildGrib2(const uint8_t *data, size_t size,
                         unsigned char *out, size_t outcap)
{
    // Carve controlling fields from the first bytes.
    if (size < 8)
        return 0;

    // gdtnum: Grid Definition Template number (Section 3). Fuzzer owns it.
    uint16_t gdtnum = (uint16_t)((data[0] << 8) | data[1]);
    // ndpts: number of data points (Section 3 field). Fuzzer owns it.
    uint32_t ndpts = (uint32_t)((data[2] << 24) | (data[3] << 16) |
                                (data[4] << 8) | data[5]);
    // sec3len: declared Section 3 length. Fuzzer owns it so it can be made
    // inconsistent with the actual emitted bytes (short / long).
    uint16_t sec3payload = (uint16_t)((data[6] << 8) | data[7]);

    const uint8_t *payload = data + 8;
    size_t payloadLen = size - 8;

    size_t pos = 0;

    // --- Section 0: "GRIB", reserved, discipline, edition, total length(8) ---
    if (outcap < 16) return 0;
    out[pos++] = 'G'; out[pos++] = 'R'; out[pos++] = 'I'; out[pos++] = 'B';
    out[pos++] = 0;            // reserved
    out[pos++] = 0;            // reserved
    out[pos++] = 0;            // discipline
    out[pos++] = 2;            // edition 2
    size_t totlenPos = pos;    // 8-byte total length, filled at end
    for (int i = 0; i < 8; i++) out[pos++] = 0;

    // --- Section 1: Identification. length(4) secnum(1) + 13 bytes body ---
    {
        size_t s1 = pos;
        if (outcap < pos + 21) return 0;
        out[pos++] = 0; out[pos++] = 0; out[pos++] = 0; out[pos++] = 21; // len=21
        out[pos++] = 1;   // section number
        // 16 bytes of identification body (centre, subcentre, tables, time...)
        for (int i = 0; i < 16; i++) out[pos++] = 0;
        (void)s1;
    }

    // --- Section 3: Grid Definition. This is the H4 target. ---
    // Layout: len(4) secnum=3(1) source(1) numpts(4) optlistoctets(1)
    //         interp(1) gdtnum(2) <template...>
    {
        size_t s3start = pos;
        // We emit a header plus a small, fuzzer-sized template body. The
        // declared length in the length field is derived from sec3payload so
        // it can disagree with the bytes actually present -> gbits may read
        // past the real section bytes when g2_unpack3 trusts the template
        // length for gdtnum.
        size_t tmplBytes = payloadLen;
        if (tmplBytes > 200) tmplBytes = 200;

        size_t fixedHdr = 14; // len(4)+sec(1)+src(1)+numpts(4)+optoct(1)+interp(1)+gdtnum(2)
        size_t sec3total = fixedHdr + tmplBytes;
        if (outcap < pos + sec3total) return 0;

        // Declared length: deliberately take the fuzzer's value so it can be
        // larger or smaller than sec3total (the inconsistency we probe).
        uint32_t declaredLen = sec3payload ? sec3payload : (uint32_t)sec3total;

        out[pos++] = (declaredLen >> 24) & 0xFF;
        out[pos++] = (declaredLen >> 16) & 0xFF;
        out[pos++] = (declaredLen >> 8) & 0xFF;
        out[pos++] = declaredLen & 0xFF;
        out[pos++] = 3;                 // section number 3
        out[pos++] = 0;                 // source of grid definition
        // number of data points (ndpts): fuzzer-controlled
        out[pos++] = (ndpts >> 24) & 0xFF;
        out[pos++] = (ndpts >> 16) & 0xFF;
        out[pos++] = (ndpts >> 8) & 0xFF;
        out[pos++] = ndpts & 0xFF;
        out[pos++] = 0;                 // number of octets for optional list
        out[pos++] = 0;                 // interpretation of optional list
        // Grid Definition Template number (fuzzer-controlled)
        out[pos++] = (gdtnum >> 8) & 0xFF;
        out[pos++] = gdtnum & 0xFF;
        // Template body: fuzz payload. Its real length (tmplBytes) may be far
        // less than what the template table for gdtnum expects -> g2_unpack3's
        // gbits loop reads beyond these bytes.
        memcpy(out + pos, payload, tmplBytes);
        pos += tmplBytes;
        (void)s3start;
    }

    // --- Section 4: Product Definition. Minimal PDT 4.0. ---
    // len(4) secnum=4(1) numcoord(2) pdtnum(2) + a few template bytes
    {
        size_t s4 = pos;
        size_t s4body = 9 + 15; // header + small template
        if (outcap < pos + s4body) return 0;
        uint32_t len4 = (uint32_t)s4body;
        out[pos++] = (len4 >> 24) & 0xFF;
        out[pos++] = (len4 >> 16) & 0xFF;
        out[pos++] = (len4 >> 8) & 0xFF;
        out[pos++] = len4 & 0xFF;
        out[pos++] = 4;        // section number 4
        out[pos++] = 0; out[pos++] = 0; // number of coordinate values
        out[pos++] = 0; out[pos++] = 0; // product definition template number 0
        for (int i = 0; i < 15; i++) out[pos++] = 0; // template body
        (void)s4;
    }

    // --- Section 5: Data Representation. DRT 5.0 simple packing. ---
    // len(4) secnum=5(1) numpts(4) drtnum(2) + template 5.0 (R,E,D,bits,type)
    {
        size_t s5body = 11 + 10;
        if (outcap < pos + s5body) return 0;
        uint32_t len5 = (uint32_t)s5body;
        out[pos++] = (len5 >> 24) & 0xFF;
        out[pos++] = (len5 >> 16) & 0xFF;
        out[pos++] = (len5 >> 8) & 0xFF;
        out[pos++] = len5 & 0xFF;
        out[pos++] = 5;        // section number 5
        // number of data points (match Section 3 ndpts)
        out[pos++] = (ndpts >> 24) & 0xFF;
        out[pos++] = (ndpts >> 16) & 0xFF;
        out[pos++] = (ndpts >> 8) & 0xFF;
        out[pos++] = ndpts & 0xFF;
        out[pos++] = 0; out[pos++] = 0; // DRT number 0 (simple packing)
        // Template 5.0: reference(4), binary scale(2), decimal scale(2),
        // bits-per-value(1), field type(1) = 10 bytes
        for (int i = 0; i < 10; i++) out[pos++] = 0;
    }

    // --- Section 6: Bit-map. Indicator 255 = no bitmap. ---
    {
        size_t s6body = 6;
        if (outcap < pos + s6body) return 0;
        uint32_t len6 = (uint32_t)s6body;
        out[pos++] = (len6 >> 24) & 0xFF;
        out[pos++] = (len6 >> 16) & 0xFF;
        out[pos++] = (len6 >> 8) & 0xFF;
        out[pos++] = len6 & 0xFF;
        out[pos++] = 6;        // section number 6
        out[pos++] = 255;      // no bitmap
    }

    // --- Section 7: Data. Small, deliberately short relative to ndpts. ---
    {
        size_t dataBytes = 2;
        size_t s7body = 5 + dataBytes;
        if (outcap < pos + s7body) return 0;
        uint32_t len7 = (uint32_t)s7body;
        out[pos++] = (len7 >> 24) & 0xFF;
        out[pos++] = (len7 >> 16) & 0xFF;
        out[pos++] = (len7 >> 8) & 0xFF;
        out[pos++] = len7 & 0xFF;
        out[pos++] = 7;        // section number 7
        for (size_t i = 0; i < dataBytes; i++) out[pos++] = 0;
    }

    // --- Section 8: End "7777" ---
    {
        if (outcap < pos + 4) return 0;
        out[pos++] = '7'; out[pos++] = '7'; out[pos++] = '7'; out[pos++] = '7';
    }

    // Fill total length (Section 0 bytes 8..15, big-endian 64-bit).
    {
        uint64_t total = (uint64_t)pos;
        for (int i = 0; i < 8; i++)
            out[totlenPos + i] = (unsigned char)((total >> (8 * (7 - i))) & 0xFF);
    }

    return pos;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 8)
        return 0;

    // Build the GRIB2 message in a heap buffer so ASan can detect reads past
    // its true end (g2clib indexes into this exact buffer).
    size_t cap = size + 512;
    unsigned char *msg = (unsigned char *)malloc(cap);
    if (!msg)
        return 0;

    size_t msgLen = BuildGrib2(data, size, msg, cap);
    if (msgLen == 0) {
        free(msg);
        return 0;
    }

    // Route 1 (new entry point): g2_info parses Section 0/1 and inventories
    // the subgrids. This exercises the message framing code directly without
    // going through GDALOpenEx / the dataset layer.
    g2int listsec0[3];
    g2int listsec1[13];
    g2int numfields = 0;
    g2int numlocal = 0;
    g2int inforc = g2_info(msg, listsec0, listsec1, &numfields, &numlocal);

    // Route 2 (the H4 target): g2_getfld drives g2_unpack3 on our Section 3,
    // whose declared GDT template length (derived from the fuzzed gdtnum and
    // sec3len) can exceed the real Section 3 bytes -> gbits reads past the
    // heap buffer 'msg'. This is the sibling path: innermost gbits caller is
    // g2_unpack3 (Section 3), not simunpack (Section 7) as in the PoC.
    if (inforc == 0 && numfields >= 1) {
        for (g2int f = 1; f <= numfields && f <= 2; ++f) {
            gribfield *gfld = nullptr;
            // unpack=1 forces full decode including Section 3 template parse.
            g2int rc = g2_getfld(msg, f, 1, 0, &gfld);
            if (rc == 0 && gfld != nullptr)
                g2_free(gfld);
        }
    } else {
        // Even when g2_info rejects framing, still attempt a decode of field 1
        // to drive g2_unpack3 on messages g2_info declines but g2_getfld
        // partially walks.
        gribfield *gfld = nullptr;
        g2int rc = g2_getfld(msg, 1, 1, 0, &gfld);
        if (rc == 0 && gfld != nullptr)
            g2_free(gfld);
    }

    free(msg);
    return 0;
}