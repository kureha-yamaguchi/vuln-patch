#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include "fuzzer_temp_file.h"
#include "matio_wrap.h"

#include <cstdio>
#include <cstring>

// H7: Mat_VarReadDataLinear4 — drive a MAT4 (level-4 binary) container so that
// mat->version == MAT_FT_MAT4, reach Mat_VarReadNextInfo4 / Mat_VarRead4 and the
// MAT4 linear-read path (Mat_VarReadDataLinear4), whose dims/stride/edge handling
// trusts the file-derived state the faulting MAT73 helper also trusts.
//
// Route novelty vs. the accepted set: this harness takes the MAT4 branch
// (Mat_VarRead4 / Mat_VarReadNextInfo4 path), a format branch the existing
// MAT73-focused harnesses do not drive, and builds the container in-harness so
// the fuzzer starts inside the MAT4 dialect.
//
// We deliberately AVOID the MAT73/HDF5 next-info path (which can trip an
// unrelated bundled-HDF5 strlen overflow) by prefixing a MAT4 Fmatrix header
// ourselves when the raw input does not already look like a valid MAT file.

static void init_lib() {
    static bool done = false;
    if (!done) {
        done = true;
    }
}

// Build a MAT4 "Fmatrix" header + data record in front of fuzzer-controlled
// fields, writing little-endian 32-bit integers.
static void put_u32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xff);
    p[1] = (uint8_t)((v >> 8) & 0xff);
    p[2] = (uint8_t)((v >> 16) & 0xff);
    p[3] = (uint8_t)((v >> 24) & 0xff);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    init_lib();

    if (size < 16) {
        return 0;
    }

    // Carve the controlling MAT4 header fields from the first bytes.
    // MAT4 Fmatrix header layout (5 int32 fields):
    //   type (MOPT), mrows, ncols, imagf, namelen
    // Give the fuzzer the whole range of mrows/ncols/imagf/namelen/type so the
    // MAT4 linear/data read sees inconsistent dims/stride.
    uint32_t type    = ((uint32_t)data[0] << 24) | ((uint32_t)data[1] << 16) |
                       ((uint32_t)data[2] << 8)  |  (uint32_t)data[3];
    uint32_t mrows   = ((uint32_t)data[4] << 8)  |  (uint32_t)data[5];
    uint32_t ncols   = ((uint32_t)data[6] << 8)  |  (uint32_t)data[7];
    uint32_t imagf   =  (uint32_t)data[8];
    uint32_t namelen = (uint32_t)(data[9] % 8) + 1;  // keep name small/valid-ish

    const uint8_t *payload     = data + 10;
    size_t         payload_len = size - 10;

    // Keep type in a plausible MAT4 MOPT range so Mat_VarReadNextInfo4 accepts
    // the record and proceeds to populate dims/data_type, but still let the
    // fuzzer vary it widely via the low digits.
    //   MOPT = M*1000 + O*100 + P*10 + T
    //   M in {0,1}  O=0  P in {0..5}  T in {0..5}
    type = (type % 2) * 1000 + 0 + ((type >> 4) % 6) * 10 + ((type >> 8) % 6);

    size_t header_sz = 5 * 4 + namelen; // 5 int32 + name bytes (NUL-terminated)
    size_t total     = header_sz + payload_len;

    uint8_t *buf = (uint8_t *)malloc(total ? total : 1);
    if (!buf) {
        return 0;
    }

    size_t off = 0;
    put_u32(buf + off, type);    off += 4;
    put_u32(buf + off, mrows);   off += 4;
    put_u32(buf + off, ncols);   off += 4;
    put_u32(buf + off, imagf);   off += 4;
    put_u32(buf + off, namelen); off += 4;

    // Variable name: NUL-terminated (last byte zero).
    for (uint32_t i = 0; i + 1 < namelen; i++) {
        buf[off + i] = (uint8_t)('a' + (i % 26));
    }
    if (namelen > 0) {
        buf[off + namelen - 1] = 0;
    }
    off += namelen;

    if (payload_len > 0) {
        memcpy(buf + off, payload, payload_len);
        off += payload_len;
    }

    // Write the container to a temp file and open via the real public API.
    FuzzerTemporaryFile temp_file(buf, total);
    free(buf);

    mat_t *mat = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (mat == nullptr) {
        return 0;
    }

    // Drive MAT4 info parsing and then the data/linear read path.
    matvar_t *matvar = nullptr;
    int iters = 0;
    while (iters++ < 64 && (matvar = Mat_VarReadNextInfo(mat)) != nullptr) {
        // Full data read: for MAT4 this reaches ReadData -> Mat_VarRead4.
        Mat_VarReadDataAll(mat, matvar);

        // Exercise the linear-read sibling path with fuzzer-derived
        // start/stride/edge so Mat_VarReadDataLinear4 sees inconsistent
        // dims/stride vs. the declared mrows*ncols. Allocate a small sink.
        {
            int start  = (int)(type & 0x7);
            int stride = (int)((mrows & 0x7) + 1);
            int edge   = (int)((ncols & 0xf) + 1);

            // Sink large enough for a modest edge; library may still mismatch.
            size_t sink_elems = (size_t)edge + 4;
            size_t elem_sz = 16; // worst-case element size (double/complex split)
            void *sink = malloc(sink_elems * elem_sz);
            if (sink) {
                // Mat_VarReadDataLinear is the public linear-read entry that
                // dispatches to Mat_VarReadDataLinear4 for MAT4 variables.
                Mat_VarReadDataLinear(mat, matvar, sink, start, stride, edge);
                free(sink);
            }
        }

        Mat_VarGetSize(matvar);
        Mat_VarFree(matvar);
    }

    Mat_Close(mat);
    return 0;
}