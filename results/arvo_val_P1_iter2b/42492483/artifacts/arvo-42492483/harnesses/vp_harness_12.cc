#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "fuzzer_temp_file.h"
#include "matio.h"

// Oracle: for a correctly-read variable, nbytes must equal
// (product of dims) * (element size) when no overflow/truncation happened.
// A mismatch means SafeMulDims/SafeMul truncated the element count that was
// later used to size the read buffer (the root cause that sized the
// overflowing memcpy). We only assert when the product is computable without
// overflowing a 64-bit accumulator, so we never false-positive on inputs the
// library itself rejected.
static void CheckSizeConsistency(matvar_t *matvar) {
    if (matvar == nullptr) return;
    if (matvar->rank <= 0 || matvar->dims == nullptr) return;
    if (matvar->class_type == MAT_C_STRUCT ||
        matvar->class_type == MAT_C_CELL ||
        matvar->class_type == MAT_C_SPARSE ||
        matvar->class_type == MAT_C_EMPTY ||
        matvar->class_type == MAT_C_OBJECT ||
        matvar->class_type == MAT_C_FUNCTION) {
        return; /* container/variable-length payloads: nbytes semantics differ */
    }
    if (matvar->data == nullptr || matvar->nbytes == 0) return;
    if (matvar->data_size <= 0) return;

    unsigned long long nelems = 1ULL;
    bool overflow = false;
    for (int i = 0; i < matvar->rank; ++i) {
        size_t d = matvar->dims[i];
        if (d == 0) { nelems = 0; break; }
        if (nelems > (0xFFFFFFFFFFFFFFFFULL / d)) { overflow = true; break; }
        nelems *= d;
    }
    if (overflow) return;

    unsigned long long esz = (unsigned long long)matvar->data_size;
    if (nelems != 0 && nelems > (0xFFFFFFFFFFFFFFFFULL / esz)) return;
    unsigned long long expected = nelems * esz;

    /* Complex data stores two planes; nbytes may legitimately be 2x. */
    unsigned long long nb = (unsigned long long)matvar->nbytes;
    if (nb == expected) return;
    if (matvar->isComplex && nb == 2ULL * expected) return;
    /* Char classes: data_size may differ from in-file element width; allow
       nbytes that is an exact multiple of nelems. */
    if (matvar->class_type == MAT_C_CHAR && nelems != 0 &&
        (nb % nelems) == 0) return;

    fprintf(stderr,
            "[oracle:nbytes_dims_mismatch] class=%d rank=%d nbytes=%llu "
            "expected=%llu (nelems=%llu esz=%llu complex=%d)\n",
            (int)matvar->class_type, matvar->rank, nb, expected,
            nelems, esz, matvar->isComplex);
    std::abort();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    FuzzerTemporaryFile temp_file(data, size);

    mat_t *mat = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (mat == nullptr) {
        return 0;
    }

    /* Enumerate variables by name, then drive the read through the by-name
       info/read entry points. This takes a different route into Mat_VarRead73
       (ReadData <- Mat_VarReadInfo/Mat_VarRead with a resolved name) than the
       generic Mat_VarReadNextInfo loop used by the reference harness. */
    size_t ndir = 0;
    char **dir = Mat_GetDir(mat, &ndir);

    if (dir != nullptr && ndir > 0) {
        /* Use a byte from the fuzz input to pick a starting offset into the
           directory so mutations explore different variables/orderings. */
        size_t start = 0;
        if (size > 0) start = data[0] % ndir;

        for (size_t k = 0; k < ndir; ++k) {
            size_t idx = (start + k) % ndir;
            const char *name = dir[idx];
            if (name == nullptr) continue;

            Mat_Rewind(mat);

            /* Read header/info for this named variable. */
            matvar_t *info = Mat_VarReadInfo(mat, name);
            if (info != nullptr) {
                Mat_VarFree(info);
            }

            Mat_Rewind(mat);

            /* Full read by name: this reaches ReadData -> Mat_VarRead73, i.e.
               the H5Dread / memcpy region that overflows. */
            matvar_t *full = Mat_VarRead(mat, name);
            if (full != nullptr) {
                /* If we survive the read on a fixed build, verify the size
                   bookkeeping that the overflow root-caused. */
                CheckSizeConsistency(full);
                Mat_VarGetSize(full);
                Mat_VarFree(full);
            }
        }
    }

    /* Also exercise the sequential by-info path with an explicit data read,
       re-entering the same region a second time within one file session. */
    Mat_Rewind(mat);
    matvar_t *matvar = nullptr;
    while ((matvar = Mat_VarReadNextInfo(mat)) != nullptr) {
        Mat_VarReadDataAll(mat, matvar);
        CheckSizeConsistency(matvar);
        Mat_VarFree(matvar);
    }

    Mat_Close(mat);
    return 0;
}