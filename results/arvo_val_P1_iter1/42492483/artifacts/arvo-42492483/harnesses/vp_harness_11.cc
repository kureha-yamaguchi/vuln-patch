#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>
#include "fuzzer_temp_file.h"
#include "matio.h"

#include <cstdio>
#include <cstring>

// Oracle: after Mat_VarReadInfo populates a variable's metadata, the number of
// bytes the library will read/allocate (nbytes) must be consistent with the
// product of its dimensions and element size.  A correct implementation keeps
// nbytes == prod(dims) * elem_size whenever that product does not overflow.
// If the library stores a wildly inconsistent nbytes (as happens when a
// corrupted HDF5 layout drives H5Dread past the allocation) we can detect the
// disagreement BEFORE the data read and report it where no sanitizer does.
static void check_size_consistency(matvar_t *matvar) {
    if (matvar == nullptr)
        return;
    if (matvar->rank <= 0 || matvar->dims == nullptr)
        return;

    // Only check the simple numeric/char classes where nbytes is a flat buffer.
    switch (matvar->class_type) {
        case MAT_C_DOUBLE:
        case MAT_C_SINGLE:
        case MAT_C_INT64:
        case MAT_C_UINT64:
        case MAT_C_INT32:
        case MAT_C_UINT32:
        case MAT_C_INT16:
        case MAT_C_UINT16:
        case MAT_C_INT8:
        case MAT_C_UINT8:
        case MAT_C_CHAR:
            break;
        default:
            return;
    }

    size_t nelems = 1;
    bool overflow = false;
    for (int i = 0; i < matvar->rank; i++) {
        size_t d = (size_t)matvar->dims[i];
        if (d != 0 && nelems > (size_t)-1 / d) {
            overflow = true;
            break;
        }
        nelems *= d;
    }
    if (overflow)
        return; // can't assert anything meaningful

    size_t elem = Mat_SizeOfClass(matvar->class_type);
    if (elem == 0)
        return;

    if (nelems != 0 && elem != 0 && nelems > (size_t)-1 / elem)
        return; // product overflows; library may legitimately clamp/reject

    size_t expected = nelems * elem;

    // matvar->nbytes is set only after a data read for some classes; guard on
    // non-zero to avoid false positives on info-only objects.
    if (matvar->nbytes != 0 && matvar->data_size != 0) {
        // When data has been read, nbytes should match expected (for the
        // non-complex case; complex doubles the storage but nelems is same).
        size_t got = matvar->nbytes;
        size_t exp_real = expected;
        size_t exp_cplx = expected; // split storage keeps per-part size equal
        if (got != exp_real && got != exp_cplx && got != 2 * exp_real) {
            fprintf(stderr,
                    "[oracle:nbytes_mismatch] class=%d rank=%d nelems=%zu "
                    "elem=%zu expected=%zu nbytes=%zu\n",
                    (int)matvar->class_type, matvar->rank, nelems, elem,
                    expected, got);
            std::abort();
        }
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    FuzzerTemporaryFile temp_file(data, size);

    mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (matfd == nullptr) {
        return 0;
    }

    // EXPLORE BEFORE ANCHOR:
    // 1) Enumerate the directory first (different query path than the reference
    //    harness's generic drive).
    size_t ndir = 0;
    char **dir = Mat_GetDir(matfd, &ndir);
    Mat_Rewind(matfd);

    // 2) For each named variable, use the named-lookup entry point
    //    (Mat_VarReadInfo by name), run the size-consistency oracle on the
    //    info-only object, then drive the data read through Mat_VarRead — a
    //    different call sequence into Mat_VarRead73 than Mat_VarReadDataAll.
    if (dir != nullptr) {
        for (size_t i = 0; i < ndir; i++) {
            if (dir[i] == nullptr)
                continue;

            matvar_t *info = Mat_VarReadInfo(matfd, dir[i]);
            if (info != nullptr) {
                // Oracle on the metadata-only object (no data read yet).
                check_size_consistency(info);
                Mat_VarGetSize(info);
                Mat_VarFree(info);
            }

            // Full read by name: routes through ReadData -> Mat_VarRead73.
            matvar_t *full = Mat_VarRead(matfd, dir[i]);
            if (full != nullptr) {
                check_size_consistency(full);
                Mat_VarGetSize(full);
                Mat_VarFree(full);
            }
        }
    }

    Mat_Rewind(matfd);

    // 3) Sequential path: read info, run oracle, then read data separately via
    //    Mat_VarReadDataAll (the anchor call that reaches Mat_VarRead73).
    matvar_t *matvar = nullptr;
    while ((matvar = Mat_VarReadNextInfo(matfd)) != nullptr) {
        check_size_consistency(matvar);
        Mat_VarReadDataAll(matfd, matvar);
        check_size_consistency(matvar);
        Mat_VarGetSize(matvar);
        Mat_VarFree(matvar);
    }

    Mat_Close(matfd);

    return 0;
}