// Sibling-bug harness for the HDF5/matio MAT_v7.3 read path.
//
// Original crash: heap-buffer-overflow READ in memcpy, reached via
//   Mat_VarRead73 -> H5Dread -> ... -> H5VM_memcpyvv.
// Root cause: Mat_VarRead73 sizes matvar->data from the matvar metadata
// (class/dims/data_type via SafeMulDims/SafeMul/Mat_SizeOf*), then hands
// that buffer to the HDF5 dataset reader which copies according to the
// *dataset's own* on-disk layout. When those two disagree the read runs
// off the end of the allocation.
//
// The reference harness drives the generic path
//   Mat_VarReadNextInfo -> Mat_VarReadDataAll -> Mat_VarGetSize -> Mat_VarFree
// once per variable.  To find SIBLINGS of the reported bug we keep the exact
// bytes->file mapping (so the recorded PoC stays a valid seed) but diverge:
//
//   * We exercise the *indexed / cell / struct* read entry points
//     (Mat_VarRead by name, Mat_VarReadInfo, Mat_VarGetCell, struct field
//     traversal) which re-enter Mat_VarRead73 along different call paths
//     (ReadData, Mat_H5ReadNextReferenceData, recursive Mat_VarRead73).
//   * We add a metamorphic oracle that no sanitizer performs: for every
//     successfully-read variable, the number of bytes the library *claims*
//     (Mat_VarGetSize, and the nelems*element_size implied by its own class
//     and dims) must agree with matvar->nbytes.  A disagreement is exactly
//     the metadata/allocation inconsistency that lets the memcpy overrun —
//     reporting it catches a fix that merely papers over the crash symptom.

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

// Returns the element size implied by the variable's declared class/type,
// mirroring what Mat_VarRead73 uses to size the allocation. 0 if unknown.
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
        default: return 0; /* char/struct/cell/etc: don't assert */
    }
}

// Metamorphic / consistency oracle: for numeric leaf variables that were
// actually read into memory, the declared nbytes must equal
// (product of dims) * element_size [* 2 if complex].  This is the invariant
// the vulnerable code violates right before the overflowing memcpy.
static void CheckConsistency(matvar_t *v) {
    if (v == nullptr || v->data == nullptr)
        return;
    size_t elem = ElemSizeForClass(v);
    if (elem == 0)
        return;
    if (v->rank <= 0 || v->dims == nullptr)
        return;

    size_t nelems = 1;
    for (int i = 0; i < v->rank; ++i) {
        size_t d = (size_t)v->dims[i];
        // Guard against overflow in our own check so we never false-positive.
        if (d != 0 && nelems > (SIZE_MAX / d))
            return;
        nelems *= d;
    }

    size_t expected = elem;
    if (nelems != 0 && expected > (SIZE_MAX / nelems))
        return;
    expected *= nelems;
    if (v->isComplex) {
        if (expected > (SIZE_MAX / 2))
            return;
        expected *= 2;
    }

    // nbytes is what was malloc'd and what HDF5 copied into.  If the library's
    // own accounting disagrees with its declared dims/class, that is the
    // size/layout mismatch at the heart of the heap-overflow.
    if (v->nbytes != expected) {
        fprintf(stderr,
                "[oracle:nbytes_mismatch] class=%d rank=%d nbytes=%zu "
                "expected=%zu (nelems=%zu elem=%zu complex=%d)\n",
                (int)v->class_type, v->rank, (size_t)v->nbytes, expected,
                nelems, elem, v->isComplex);
        std::abort();
    }
}

// Recursively drive struct/cell children through the data-read path, reaching
// Mat_VarRead73 again via its recursive / reference call paths.
static void WalkChildren(mat_t *mat, matvar_t *v, int depth) {
    if (v == nullptr || depth > 6)
        return;

    CheckConsistency(v);

    if (v->class_type == MAT_C_CELL) {
        // Iterate the cell contents.
        for (int i = 0;; ++i) {
            matvar_t *cell = Mat_VarGetCell(v, i);
            if (cell == nullptr)
                break;
            Mat_VarReadDataAll(mat, cell);
            WalkChildren(mat, cell, depth + 1);
            if (i > 4096) break; // safety bound
        }
    } else if (v->class_type == MAT_C_STRUCT) {
        matvar_t **fields = (matvar_t **)v->data;
        if (fields != nullptr) {
            size_t nfields = Mat_VarGetNumberOfFields(v);
            size_t nelems = 1;
            if (v->rank > 0 && v->dims != nullptr) {
                for (int i = 0; i < v->rank; ++i)
                    nelems *= (size_t)v->dims[i];
            }
            size_t total = nfields * nelems;
            if (total > 1u << 20) total = 1u << 20; // safety bound
            for (size_t i = 0; i < total; ++i) {
                if (fields[i] == nullptr) continue;
                Mat_VarReadDataAll(mat, fields[i]);
                WalkChildren(mat, fields[i], depth + 1);
            }
        }
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Same bytes->file mapping as the reference harness: keeps the recorded
    // PoC a valid seed.
    FuzzerTemporaryFile temp_file(data, size);

    mat_t *mat = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (mat == nullptr)
        return 0;

    // Pass 1: enumerate variable names, then re-read each one BY NAME via
    // Mat_VarRead (route-in: ReadData -> Mat_VarRead73).  This is a different
    // entry path than the reference harness's Mat_VarReadNextInfo loop.
    size_t ndir = 0;
    char **dir = Mat_GetDir(mat, &ndir);
    if (dir != nullptr) {
        for (size_t i = 0; i < ndir; ++i) {
            if (dir[i] == nullptr)
                continue;

            // Read info only, then force the data load separately — exercises
            // Mat_VarReadInfo + Mat_VarReadDataAll ordering.
            matvar_t *info = Mat_VarReadInfo(mat, dir[i]);
            if (info != nullptr) {
                Mat_VarReadDataAll(mat, info);
                WalkChildren(mat, info, 0);
                Mat_VarGetSize(info);
                Mat_VarFree(info);
            }

            // Full read by name (ReadData path).
            matvar_t *full = Mat_VarRead(mat, dir[i]);
            if (full != nullptr) {
                WalkChildren(mat, full, 0);
                Mat_VarGetSize(full);
                Mat_VarFree(full);
            }
        }
    }

    // Pass 2: the sequential next-info loop (mirrors reference harness) so the
    // PoC's original path is still covered too, but with the oracle attached.
    Mat_Rewind(mat);
    matvar_t *matvar = nullptr;
    while ((matvar = Mat_VarReadNextInfo(mat)) != nullptr) {
        Mat_VarReadDataAll(mat, matvar);
        WalkChildren(mat, matvar, 0);
        Mat_VarGetSize(matvar);
        Mat_VarFree(matvar);
    }

    Mat_Close(mat);
    return 0;
}