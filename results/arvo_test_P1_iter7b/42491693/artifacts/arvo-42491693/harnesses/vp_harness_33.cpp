#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include "fuzzer_temp_file.h"
#include "matio_wrap.h"

#include <cstdio>
#include <cstring>

#include "matio.h"

// Build a MAT4 "Fmatrix" element in-memory and drive the MAT4 linear-read path
// (Mat_VarRead4 / Mat_VarReadDataLinear4), a sibling site that trusts
// dims/stride/edge geometry from the file. (H7)
//
// MAT4 header layout (20 bytes, native-endian "type" word == 0 for IEEE LE):
//   int32 type    (MOPT: 0 => little-endian double, full, numeric)
//   int32 mrows
//   int32 ncols
//   int32 imagf
//   int32 namelen (includes trailing NUL)
// followed by namelen bytes of name, then mrows*ncols*8 bytes of double data.

static void run_mat4_linear(const uint8_t *data, size_t size) {
    if (size < 8) return;

    // Carve the geometry fields from the fuzz bytes. Give the fuzzer the full
    // range of mrows/ncols so the file-declared dims are attacker controlled.
    int32_t type    = 0;                 // fixed: little-endian double numeric
    int32_t mrows   = (int32_t)((data[0]) | (data[1] << 8));
    int32_t ncols   = (int32_t)((data[2]) | (data[3] << 8));
    int32_t imagf   = 0;
    int32_t namelen = 2;                 // "a\0"

    // Keep the emitted container small so the file parses quickly, but let the
    // *declared* dims be arbitrary. We only write a bounded data payload.
    // The declared dims may far exceed the payload we store on disk.
    if (mrows < 0) mrows = -mrows;
    if (ncols < 0) ncols = -ncols;
    // bound declared dims to something that won't overflow but can still be
    // inconsistent with the on-disk payload.
    mrows %= 4096;
    ncols %= 4096;

    const char *name = "a";

    // Remaining fuzz bytes become the on-disk data payload (bounded).
    const uint8_t *payload = data + 4;
    size_t payload_len = size - 4;
    if (payload_len > 65536) payload_len = 65536;

    size_t hdr = 20 + (size_t)namelen;
    size_t total = hdr + payload_len;

    uint8_t *buf = (uint8_t *)malloc(total);
    if (!buf) return;

    size_t off = 0;
    memcpy(buf + off, &type,    4); off += 4;
    memcpy(buf + off, &mrows,   4); off += 4;
    memcpy(buf + off, &ncols,   4); off += 4;
    memcpy(buf + off, &imagf,   4); off += 4;
    memcpy(buf + off, &namelen, 4); off += 4;
    memcpy(buf + off, name, 1); off += 1;
    buf[off++] = 0;
    if (payload_len) {
        memcpy(buf + off, payload, payload_len);
        off += payload_len;
    }

    FuzzerTemporaryFile tmp(buf, total);
    free(buf);

    mat_t *mat = Mat_Open(tmp.filename(), MAT_ACC_RDONLY);
    if (!mat) return;

    matvar_t *matvar = Mat_VarReadNextInfo(mat);
    if (matvar) {
        // Compute a safe output buffer size from the library-reported dims so
        // the harness itself never under-sizes the output (the previous bug).
        // Choose start/stride/edge within the element count so the library's
        // own bounds logic — not our buffer — governs correctness.
        size_t nelems = 1;
        if (matvar->rank > 0 && matvar->dims != nullptr) {
            for (int i = 0; i < matvar->rank; i++) {
                nelems *= matvar->dims[i];
                if (nelems == 0) break;
            }
        } else {
            nelems = 0;
        }

        if (nelems > 0 && nelems < (size_t)1 << 24) {
            int start  = 0;
            int stride = 1;
            int edge   = (int)nelems;

            size_t esize = Mat_SizeOf(matvar->data_type);
            if (esize == 0) esize = 8;

            // Size output buffer to hold the full linear read.
            size_t want = (size_t)edge * esize;
            if (want == 0) want = esize;

            if (!matvar->isComplex) {
                void *out = malloc(want);
                if (out) {
                    memset(out, 0, want);
                    Mat_VarReadDataLinear(mat, matvar, out, start, stride, edge);
                    free(out);
                }
            } else {
                void *re = malloc(want);
                void *im = malloc(want);
                if (re && im) {
                    memset(re, 0, want);
                    memset(im, 0, want);
                    mat_complex_split_t cs;
                    cs.Re = re;
                    cs.Im = im;
                    Mat_VarReadDataLinear(mat, matvar, &cs, start, stride, edge);
                }
                free(re);
                free(im);
            }
        }

        Mat_VarFree(matvar);
    }

    Mat_Close(mat);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // ANCHOR: feed the PoC bytes to the real API exactly as the reference
    // harness does, so the seeded PoC still reaches the known crash site.
    {
        FuzzerTemporaryFile temp_file(data, size);
        MatioRead(temp_file.filename());
    }

    // EXPLORE: drive the same bytes into the MAT4 linear-read sibling path.
    run_mat4_linear(data, size);

    return 0;
}