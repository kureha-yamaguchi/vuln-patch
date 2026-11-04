#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

// Sibling-bug harness for the HDF5/matio heap-buffer-overflow originally seen
// in Mat_VarRead73 -> H5Dread -> ... -> memcpy.
//
// Root cause: matvar->nbytes (the size of the destination buffer allocated in
// Mat_VarRead73 from dims * data_size) is computed independently of the amount
// of data the HDF5 layer actually transfers (sized from the on-disk layout,
// H5O_layout_copy). When the two disagree, the HDF5 read memcpy's past the
// malloc'd destination. The reference harness reaches this through
// Mat_VarReadDataAll on the sequential dir walk.
//
// This harness drives the SAME parsed state through a DIFFERENT entry path:
//   - Mat_GetDir enumerates variable names;
//   - each name is read via Mat_VarRead (name-based, random-access path:
//     Mat_VarReadInfo + ReadData) rather than the sequential
//     Mat_VarReadNextInfo + Mat_VarReadDataAll used by the reference harness.
// Mat_VarRead routes into ReadData -> Mat_VarRead73, a distinct call stack
// into the vulnerable region, and also exercises re-entrant / repeated reads.
//
// It also adds a metamorphic oracle (no sanitizer checks this): the declared
// element-count-times-element-size must agree with matvar->nbytes for any
// correct implementation. A mismatch after a successful read is exactly the
// buffer/size disagreement that underlies the overflow, and we report it even
// if the overflow itself was silently clamped by a fix.

static size_t ElemSizeForClass(const matvar_t *v) {
    switch (v->class_type) {
        case MAT_C_DOUBLE: return sizeof(double);
        case MAT_C_SINGLE: return sizeof(float);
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

static void CheckSizeConsistency(const matvar_t *v) {
    if (v == nullptr) return;
    size_t esize = ElemSizeForClass(v);
    if (esize == 0) return;            // only check fixed-width numeric classes
    if (v->rank <= 0 || v->dims == nullptr) return;
    if (v->nbytes == 0) return;        // nothing was read / empty var

    // Recompute element count from declared dimensions.
    size_t nelems = 1;
    bool overflow = false;
    for (int i = 0; i < v->rank; i++) {
        size_t d = (size_t)v->dims[i];
        if (d != 0 && nelems > (size_t)-1 / d) { overflow = true; break; }
        nelems *= d;
    }
    if (overflow) return;

    // For complex data the byte count may represent two planes; allow both.
    size_t expected = nelems * esize;
    size_t expected_cplx = expected * 2;

    if (v->nbytes != expected && v->nbytes != expected_cplx) {
        fprintf(stderr,
                "[oracle:nbytes_vs_dims] class=%d rank=%d nelems=%zu esize=%zu "
                "expected=%zu expected_cplx=%zu nbytes=%zu isComplex=%d\n",
                (int)v->class_type, v->rank, nelems, esize,
                expected, expected_cplx, (size_t)v->nbytes,
                (int)v->isComplex);
        std::abort();
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Keep the PoC byte-to-API mapping: raw bytes -> temp file -> Mat_Open.
    FuzzerTemporaryFile temp_file(data, size);

    mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (matfd == nullptr) {
        return 0;
    }

    // Enumerate variable names up front (snapshot them — the dir pointer is
    // owned by the mat_t and we are about to do name-based reads).
    size_t n = 0;
    char **dir = Mat_GetDir(matfd, &n);

    std::vector<std::string> names;
    if (dir != nullptr) {
        for (size_t i = 0; i < n; i++) {
            if (dir[i] != nullptr) {
                names.emplace_back(dir[i]);
            }
        }
    }

    // DIFFERENT ENTRY PATH: random-access name-based read. This goes through
    // Mat_VarRead -> Mat_VarReadInfo + ReadData -> Mat_VarRead73, a distinct
    // call stack into the vulnerable region versus the sequential
    // Mat_VarReadNextInfo + Mat_VarReadDataAll used by the stock harness.
    for (const std::string &nm : names) {
        Mat_Rewind(matfd);
        matvar_t *v = Mat_VarRead(matfd, nm.c_str());
        if (v != nullptr) {
            Mat_VarGetSize(v);
            CheckSizeConsistency(v);

            // Re-entrant / repeated read of the same named variable: this
            // drives Mat_VarRead73 again on already-populated state, another
            // way to reach the read path the fix may not have hardened.
            Mat_Rewind(matfd);
            matvar_t *v2 = Mat_VarRead(matfd, nm.c_str());
            if (v2 != nullptr) {
                CheckSizeConsistency(v2);
                Mat_VarFree(v2);
            }
            Mat_VarFree(v);
        }
    }

    // Also exercise the info-then-explicit-ReadData split, which routes the
    // SAME input through ReadData (route-in) distinctly from VarReadDataAll.
    Mat_Rewind(matfd);
    for (const std::string &nm : names) {
        matvar_t *info = Mat_VarReadInfo(matfd, nm.c_str());
        if (info != nullptr) {
            Mat_VarReadDataAll(matfd, info);
            CheckSizeConsistency(info);
            Mat_VarFree(info);
        }
    }

    Mat_Close(matfd);
    return 0;
}