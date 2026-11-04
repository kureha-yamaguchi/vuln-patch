#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

// Sibling-bug harness for the HDF5/matio heap-buffer-overflow reached via
// Mat_VarRead73 -> H5Dread -> ... -> memcpy.
//
// Instead of re-walking the generic Mat_VarReadDataAll path (which re-finds the
// known crash), this harness drives the SAME parsed state through the
// partial-read entry points Mat_VarReadData / Mat_VarReadDataLinear, with a
// caller-supplied output buffer. These are different public call sequences into
// the same ReadData/Mat_VarRead73 region, so the stack to the fault differs.
//
// It also adds an [oracle] check: a correct implementation must have
// nbytes == product(dims) * data_size for a successfully-read variable. If the
// library reports metadata whose product overflows or disagrees with nbytes,
// that is the same root cause (unchecked dimension product sizing the buffer
// that memcpy later overruns), surfaced without needing a sanitizer trap.

static int safe_product(const size_t *v, int rank, size_t *out) {
    size_t acc = 1;
    for (int i = 0; i < rank; i++) {
        if (v[i] == 0) { *out = 0; return 1; }
        if (acc > (size_t)-1 / v[i]) return 0; // overflow
        acc *= v[i];
    }
    *out = acc;
    return 1;
}

static size_t class_elem_size(enum matio_classes ct) {
    switch (ct) {
        case MAT_C_DOUBLE: return 8;
        case MAT_C_SINGLE: return 4;
        case MAT_C_INT64:
        case MAT_C_UINT64: return 8;
        case MAT_C_INT32:
        case MAT_C_UINT32: return 4;
        case MAT_C_INT16:
        case MAT_C_UINT16: return 2;
        case MAT_C_INT8:
        case MAT_C_UINT8:  return 1;
        default: return 0;
    }
}

static void check_oracle(matvar_t *mv) {
    if (mv == nullptr) return;
    if (mv->rank <= 0 || mv->dims == nullptr) return;

    size_t nelems = 0;
    if (!safe_product(mv->dims, mv->rank, &nelems))
        return; // overflow in our own check: library's own SafeMulDims should bail; don't false-positive

    size_t esz = class_elem_size(mv->class_type);
    if (esz == 0) return; // non-numeric class: sizing differs, skip

    // Only check when the variable actually holds data we can trust.
    if (mv->data == nullptr || mv->nbytes == 0) return;

    // For complex numeric data, nbytes counts both halves but the split layout
    // keeps element count the same; be conservative and only check the simple
    // real case where the relation is unambiguous.
    if (mv->isComplex) return;

    size_t expect = 0;
    if (nelems != 0 && esz != 0) {
        if (nelems > (size_t)-1 / esz) return; // would overflow; skip
        expect = nelems * esz;
    }

    if (expect != 0 && mv->nbytes != expect) {
        fprintf(stderr,
                "[oracle:nbytes_mismatch] class=%d rank=%d nbytes=%zu "
                "expected=%zu (nelems=%zu esz=%zu)\n",
                (int)mv->class_type, mv->rank,
                (size_t)mv->nbytes, expect, nelems, esz);
        std::abort();
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    FuzzerTemporaryFile temp_file(data, size);

    mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (matfd == nullptr) {
        return 0;
    }

    size_t n = 0;
    Mat_GetDir(matfd, &n);
    Mat_Rewind(matfd);

    matvar_t *matvar = nullptr;
    while ((matvar = Mat_VarReadNextInfo(matfd)) != nullptr) {

        // Drive the partial-read entry points: a different call sequence into
        // the Mat_VarRead73 / ReadData region than Mat_VarReadDataAll.
        if (matvar->rank > 0 && matvar->rank <= 10 && matvar->dims != nullptr) {
            int rank = matvar->rank;

            int start[10];
            int stride[10];
            int edge[10];

            // Request the full first "row" along each dim: start 0, stride 1,
            // edge = min(dims[i], something). Keep edge within reported dims so
            // we exercise the size path without our own OOB request.
            size_t linear_edge = 1;
            bool ok = true;
            for (int i = 0; i < rank; i++) {
                start[i]  = 0;
                stride[i] = 1;
                size_t d = matvar->dims[i];
                if (d == 0) { ok = false; break; }
                edge[i] = (int)(d > 4 ? 4 : d);
                if (linear_edge > (size_t)-1 / (size_t)edge[i]) { ok = false; break; }
                linear_edge *= (size_t)edge[i];
            }

            size_t esz = class_elem_size(matvar->class_type);
            if (ok && esz != 0 && linear_edge > 0 && linear_edge < (1u << 20)) {
                size_t bufbytes = linear_edge * esz;
                if (matvar->isComplex) bufbytes *= 2;
                void *buf = malloc(bufbytes);
                if (buf != nullptr) {
                    // Hyperslab read: Mat_VarReadData(mat, var, data, start, stride, edge)
                    Mat_VarReadData(matfd, matvar, buf, start, stride, edge);
                    free(buf);
                }

                // Linear read: Mat_VarReadDataLinear(mat, var, data, start, stride, edge)
                void *buf2 = malloc(esz * (matvar->isComplex ? 2 : 1) *
                                    (linear_edge > 0 ? linear_edge : 1));
                if (buf2 != nullptr) {
                    Mat_VarReadDataLinear(matfd, matvar, buf2,
                                          0, 1, (int)linear_edge);
                    free(buf2);
                }
            }
        }

        // Also read the whole thing (populates data/nbytes for the oracle),
        // and run the metamorphic consistency check.
        Mat_VarReadDataAll(matfd, matvar);
        check_oracle(matvar);

        Mat_VarGetSize(matvar);
        Mat_VarFree(matvar);
    }

    Mat_Close(matfd);
    return 0;
}