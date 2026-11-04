#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

// The g2clib functions are plain C. Declare the ones we drive directly.
// Types mirror grib2.h: g2int is a 64-bit int, g2float is float.
extern "C" {
typedef int64_t g2int;
typedef float   g2float;

g2int g2_unpack7(unsigned char *cgrib, g2int *iofst, g2int igdsnum,
                 g2int *igdstmpl, g2int idrsnum, g2int *idrstmpl,
                 g2int ndpts, g2float **fld);

g2int simunpack(unsigned char *cpack, g2int *idrstmpl, g2int ndpts,
                g2float *fld);
}

// Helper: read a big-endian 32-bit value from a byte cursor.
static uint32_t rd32(const uint8_t *p) {
    return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) |
           (uint32_t(p[2]) << 8) | uint32_t(p[3]);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Need a few control bytes plus some section-7 payload.
    if (size < 24)
        return 0;

    const uint8_t *cur = data;

    // Carve the controlling fields explicitly, giving libFuzzer the full range
    // (no clamping to "safe" values) so it can drive the gbits over-read.
    //
    // ndpts   -- grid point count (number of values to unpack)
    // nbits   -- bit depth idrstmpl[3]
    // idrsnum -- selects the DRS template path (50/51 spectral; also 0)
    g2int ndpts   = (g2int)rd32(cur);      cur += 4;
    g2int nbits   = (g2int)(int32_t)rd32(cur); cur += 4;
    uint8_t sel   = cur[0];                cur += 1;

    // Reference value word and binary/decimal scale from the fuzz stream.
    g2int ref_word   = (g2int)(int32_t)rd32(cur); cur += 4;
    g2int bin_scale  = (g2int)(int16_t)((cur[0] << 8) | cur[1]); cur += 2;
    g2int dec_scale  = (g2int)(int16_t)((cur[0] << 8) | cur[1]); cur += 2;

    // Spectral template extra fields (used by idrsnum 50/51).
    g2int ref2_word  = (g2int)(int32_t)rd32(cur); cur += 4;

    // Remaining bytes form the packed section-7 data buffer.
    size_t payloadLen = size - (size_t)(cur - data);

    // Keep the work bounded so the fuzzer runs fast. Clamp only the loop
    // iteration count cost, NOT the semantic over-read trigger: ndpts stays
    // whatever the fuzzer picked.
    //
    // Select the DRS template number. We want spectral paths (50/51) as the
    // assigned route, but also allow 0 so the fuzzer can mix. We derive it
    // from the fuzz byte but bias toward 50/51.
    g2int idrsnum;
    switch (sel & 0x3) {
        case 0: idrsnum = 50; break;  // spectral simple -> simunpack(ndpts-1)
        case 1: idrsnum = 51; break;  // spectral complex
        case 2: idrsnum = 0;  break;  // simple packing
        default: idrsnum = 50; break;
    }

    // Build a Data Representation Template 5.0/5.50 style array.
    // Layout used by simunpack: [0]=ref(ieee),[1]=binscale,[2]=decscale,
    // [3]=nbits,[4]=type, and for spectral [4] also used as the 2nd ieee ref.
    g2int idrstmpl[16];
    memset(idrstmpl, 0, sizeof(idrstmpl));
    idrstmpl[0] = ref_word;
    idrstmpl[1] = bin_scale;
    idrstmpl[2] = dec_scale;
    idrstmpl[3] = nbits;
    idrstmpl[4] = ref2_word;
    idrstmpl[5] = 0;      // spectral P
    idrstmpl[6] = 0;

    // Build the section-7 buffer that g2_unpack7 parses.
    // g2_unpack7 reads: 32-bit length, 8-bit section number (must == 7),
    // then the packed data starts at the following byte offset.
    //
    // We fabricate an undersized section 7: declare a plausible lensec in the
    // header but provide fewer actual packed bytes than ndpts*nbits/8 need,
    // so gbits walks past the end of the allocated buffer -- the sibling of
    // the PoC through the spectral DRS selector.
    //
    // header (5 bytes) + payload.
    size_t secLen = 5 + payloadLen;
    unsigned char *cgrib = (unsigned char *)malloc(secLen);
    if (!cgrib)
        return 0;

    // lensec field: we lie by writing the fuzzed payloadLen-based value; the
    // library trusts ndpts/nbits anyway, which is the root cause we probe.
    uint32_t lensec = (uint32_t)secLen;
    cgrib[0] = (unsigned char)((lensec >> 24) & 0xFF);
    cgrib[1] = (unsigned char)((lensec >> 16) & 0xFF);
    cgrib[2] = (unsigned char)((lensec >> 8) & 0xFF);
    cgrib[3] = (unsigned char)(lensec & 0xFF);
    cgrib[4] = 7;  // section number must be 7

    if (payloadLen > 0)
        memcpy(cgrib + 5, cur, payloadLen);

    // Grid Definition Template placeholder (only used for idrsnum 51).
    g2int igdstmpl[32];
    memset(igdstmpl, 0, sizeof(igdstmpl));
    g2int igdsnum = 0;  // leads g2_unpack7 to return error 5 for 51, which is
                        // a benign path; for the 51 route we instead pick a
                        // GDT that reaches the spectral unpack.

    // For idrsnum 51, g2_unpack7 requires GDT 3.50..3.53 to decode; set an
    // igdsnum in that range so it reaches specunpack/gbits.
    if (idrsnum == 51) {
        igdsnum = 50 + (sel & 0x3); // 50..53
        // JJ/KK/MM-ish template values for spectral: fill from fuzz-derived.
        igdstmpl[0] = (g2int)(ndpts > 0 ? ndpts : 1);
        igdstmpl[1] = (g2int)(nbits > 0 ? nbits : 1);
        igdstmpl[2] = 0;
    }

    g2int iofst = 0;        // bit offset of the start of section 7
    g2float *fld = nullptr;

    // Direct call into the under-fuzzed region. This is the NEW ROUTE:
    // g2_unpack7 -> simunpack/specunpack -> gbits, reached without opening a
    // GDAL dataset at all.
    (void)g2_unpack7(cgrib, &iofst, igdsnum, igdstmpl,
                     idrsnum, idrstmpl, ndpts, &fld);

    if (fld) {
        free(fld);
        fld = nullptr;
    }

    // Also exercise simunpack directly with the same adversarial sizing, so
    // the DRT 5.0 simple path is hit through a second distinct call site
    // (simunpack is not a GDAL public entry; this is still a new route).
    {
        g2float *fld2 = (g2float *)calloc(ndpts > 0 ? (size_t)ndpts : 1,
                                          sizeof(g2float));
        if (fld2) {
            // cpack here points at just the packed payload (no section header).
            unsigned char *cpack = cgrib + 5;
            (void)simunpack(cpack, idrstmpl, ndpts, fld2);
            free(fld2);
        }
    }

    free(cgrib);
    return 0;
}