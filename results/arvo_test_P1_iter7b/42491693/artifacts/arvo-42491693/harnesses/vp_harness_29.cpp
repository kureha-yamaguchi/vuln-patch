#include <cstddef>
#include <cstdint>
#include <cstdlib>

#include "fuzzer_temp_file.h"
#include "matio_wrap.h"

#include <cstdio>
#include <cstring>

/*
 * H7: Mat_VarReadDataLinear4 (MAT4 level-4 binary).
 *
 * Route: Mat_Open on a MAT4 file we synthesize in the harness ->
 *        Mat_VarReadNextInfo -> Mat_VarReadDataLinear(mat, matvar, ...).
 *
 * We build a MAT4 "Fmatrix" header so the library picks MAT_FT_MAT4, then let
 * the fuzzer own mrows/ncols/type/namelen and the data payload.  This exercises
 * a sibling of the faulting function: Mat_VarReadDataLinear4 trusts the
 * file-derived rank/dims/stride/edge and matvar->internal->datapos exactly the
 * way Mat_H5ReadNextReferenceData trusts its child/internal pointers.
 *
 * We give libFuzzer the whole range of the controlling fields (type / mrows /
 * ncols / imagf / namelen) rather than clamping to safe values, and drive the
 * linear-read API with fuzzer-owned start/stride/edge.
 */

/* MAT4 numeric type codes used by the "type" (MOPT) field. */
static const int MAT4_TYPE_DOUBLE = 0; /* miDOUBLE */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* We need enough bytes to carve the controlling fields plus some payload. */
    if (size < 32)
        return 0;

    size_t pos = 0;

    /* Carve the controlling fields from the fuzz bytes. */
    uint8_t  type_byte  = data[pos++];   /* selects MAT4 class/data type */
    uint8_t  imagf_byte = data[pos++];   /* complex flag */
    uint8_t  name_byte  = data[pos++];   /* name length control */

    int32_t  mrows = (int32_t)((uint32_t)data[pos] | ((uint32_t)data[pos+1] << 8) |
                               ((uint32_t)data[pos+2] << 16) | ((uint32_t)data[pos+3] << 24));
    pos += 4;
    int32_t  ncols = (int32_t)((uint32_t)data[pos] | ((uint32_t)data[pos+1] << 8) |
                               ((uint32_t)data[pos+2] << 16) | ((uint32_t)data[pos+3] << 24));
    pos += 4;

    /* linear-read parameters, fuzzer-owned (full range). */
    int32_t  start  = (int32_t)((uint32_t)data[pos] | ((uint32_t)data[pos+1] << 8) |
                                ((uint32_t)data[pos+2] << 16) | ((uint32_t)data[pos+3] << 24));
    pos += 4;
    int32_t  stride = (int32_t)((uint32_t)data[pos] | ((uint32_t)data[pos+1] << 8) |
                                ((uint32_t)data[pos+2] << 16) | ((uint32_t)data[pos+3] << 24));
    pos += 4;
    int32_t  edge   = (int32_t)((uint32_t)data[pos] | ((uint32_t)data[pos+1] << 8) |
                                ((uint32_t)data[pos+2] << 16) | ((uint32_t)data[pos+3] << 24));
    pos += 4;

    /*
     * Build the MAT4 variable header.  A MAT4 variable is:
     *   int32 type   (MOPT: endianness*1000 + class*100 + ... + numeric type)
     *   int32 mrows
     *   int32 ncols
     *   int32 imagf  (0/1)
     *   int32 namelen (includes NUL terminator)
     *   char  name[namelen]
     *   <data>
     *
     * We keep the MOPT "type" mostly in a valid-ish range so the parser does
     * not reject the file outright, but let the fuzzer tweak the low digits.
     */
    int32_t mopt_type = (type_byte % 5); /* low digit: numeric type */
    /* keep platform/order/class digits = 0 so it parses as little-endian double matrix */

    int32_t imagf   = (int32_t)(imagf_byte & 1);
    int32_t namelen = (int32_t)((name_byte % 16) + 1); /* 1..16, includes NUL */

    /* Remaining bytes form the name + numeric payload. */
    const uint8_t *rest    = data + pos;
    size_t         rest_len = size - pos;

    /* Compose the file image. */
    size_t header_bytes = 5 * 4;               /* 5 int32 fields */
    size_t name_bytes   = (size_t)namelen;
    size_t payload_len  = (rest_len > name_bytes) ? (rest_len - name_bytes) : 0;

    size_t total = header_bytes + name_bytes + payload_len;
    uint8_t *buf = (uint8_t *)malloc(total ? total : 1);
    if (buf == nullptr)
        return 0;

    size_t off = 0;
    memcpy(buf + off, &mopt_type, 4); off += 4;
    memcpy(buf + off, &mrows,     4); off += 4;
    memcpy(buf + off, &ncols,     4); off += 4;
    memcpy(buf + off, &imagf,     4); off += 4;
    memcpy(buf + off, &namelen,   4); off += 4;

    /* Name: copy from rest, ensure it is NUL-terminated at the end. */
    for (int i = 0; i < namelen; i++) {
        uint8_t c = ((size_t)i < rest_len) ? rest[i] : 0;
        buf[off + i] = (i == namelen - 1) ? 0 : (c ? c : (uint8_t)'a');
    }
    off += name_bytes;

    /* Payload */
    if (payload_len > 0) {
        const uint8_t *payload = rest + name_bytes;
        memcpy(buf + off, payload, payload_len);
        off += payload_len;
    }

    /* Write to a temp file and open through the real MAT4 path. */
    FuzzerTemporaryFile temp_file(buf, total);
    free(buf);

    mat_t *mat = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (mat == nullptr)
        return 0;

    matvar_t *matvar = nullptr;
    while ((matvar = Mat_VarReadNextInfo(mat)) != nullptr) {
        /*
         * Primary new route: drive the linear read API, which lands in
         * Mat_VarReadDataLinear4 for a MAT4 variable.  Use fuzzer-owned
         * start/stride/edge (full range) and give it a small output buffer.
         *
         * Note: Mat_VarReadDataLinear4 trusts matvar->rank/dims/data_type and
         * matvar->internal->datapos derived from the file.  We allocate an
         * output buffer sized from the fuzzer-provided edge so a mismatch
         * between the file's declared dims and what the library computes is not
         * masked by an over-large buffer.
         */
        if (!matvar->isComplex) {
            size_t want = 1;
            if (edge > 0 && edge < 1 << 20)
                want = (size_t)edge * sizeof(double);
            void *out = malloc(want ? want : 1);
            if (out) {
                Mat_VarReadDataLinear(mat, matvar, out, start, stride, edge);
                free(out);
            }
        } else {
            /* Complex: allocate split buffers. */
            size_t want = 1;
            if (edge > 0 && edge < 1 << 20)
                want = (size_t)edge * sizeof(double);
            double *re = (double *)malloc(want ? want : 1);
            double *im = (double *)malloc(want ? want : 1);
            if (re && im) {
                mat_complex_split_t split;
                split.Re = re;
                split.Im = im;
                Mat_VarReadDataLinear(mat, matvar, &split, start, stride, edge);
            }
            free(re);
            free(im);
        }

        /* Also walk the generic read-all path for breadth. */
        Mat_VarReadDataAll(mat, matvar);
        Mat_VarGetSize(matvar);
        Mat_VarFree(matvar);
    }

    Mat_Close(mat);
    return 0;
}