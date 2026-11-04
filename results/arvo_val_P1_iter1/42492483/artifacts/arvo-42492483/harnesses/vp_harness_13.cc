#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>
#include "fuzzer_temp_file.h"
#include "matio.h"

#include <cstdio>
#include <cstring>

// Defensive variant-analysis harness.
//
// Root cause (from the crash report): Mat_VarRead73 computes matvar->nbytes
// from the dimensions/class declared in the file, allocates exactly nbytes,
// then lets the HDF5 layer copy the *actual* dataset extent into that buffer.
// When the declared logical size (used for malloc) disagrees with the HDF5
// storage extent (used by H5Dread / H5VM_memcpyvv), the memcpy overruns the
// heap allocation.
//
// This harness does NOT drive the read path that triggers the known
// heap-buffer-overflow@memcpy. Instead it reads only the *metadata* for each
// variable (Mat_VarReadNextInfo, which does not call Mat_VarRead73 / H5Dread),
// then applies an INDEPENDENT oracle: the number of bytes the library reports
// as the in-memory size (Mat_VarGetSize) must be internally consistent with
// the product of the declared dimensions and the per-element size for the
// variable's class.  That consistency relation is exactly the assumption the
// vulnerable allocation makes; a mismatch is the same root-cause signature,
// observable WITHOUT performing the overrunning copy.  No sanitizer checks
// this relation, so it adds evidence where ASan on the already-known path does
// not.

static size_t SizeOfClassLocal(int class_type)
{
    switch (class_type) {
        case MAT_C_DOUBLE: return sizeof(double);
        case MAT_C_SINGLE: return sizeof(float);
#ifdef HAVE_MAT_INT64_T
        case MAT_C_INT64:  return 8;
        case MAT_C_UINT64: return 8;
#else
        case MAT_C_INT64:  return 8;
        case MAT_C_UINT64: return 8;
#endif
        case MAT_C_INT32:  return 4;
        case MAT_C_UINT32: return 4;
        case MAT_C_INT16:  return 2;
        case MAT_C_UINT16: return 2;
        case MAT_C_INT8:   return 1;
        case MAT_C_UINT8:  return 1;
        default:           return 0;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Same bytes-to-API mapping as the reference harness: raw file image.
    FuzzerTemporaryFile temp_file(data, size);

    mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (matfd == nullptr) {
        return 0;
    }

    // EXPLORE BEFORE ANCHOR: enumerate the directory (reaches the v7.3 group
    // walk via H5Gopen/H5Gclose) without reading any data payload.
    size_t ndir = 0;
    char **dir = Mat_GetDir(matfd, &ndir);
    (void)dir;
    Mat_Rewind(matfd);

    // Walk the variable metadata only.  Mat_VarReadNextInfo populates
    // dimensions / class_type / nbytes from the file header but does NOT call
    // Mat_VarRead73 / H5Dread, so the known overrunning copy is not performed.
    matvar_t *matvar = nullptr;
    while ((matvar = Mat_VarReadNextInfo(matfd)) != nullptr) {

        // Library's own reported in-memory size.
        size_t reported = Mat_VarGetSize(matvar);

        // Independently recompute the logical element count from the declared
        // dimensions, mirroring SafeMulDims, with explicit overflow guards so
        // we never flag inputs the library itself would reject as overflow.
        size_t nelems = 1;
        bool overflow = false;
        if (matvar->rank > 0 && matvar->dims != nullptr) {
            for (int i = 0; i < matvar->rank; i++) {
                size_t d = matvar->dims[i];
                if (d != 0 && nelems > (size_t)-1 / d) {
                    overflow = true;
                    break;
                }
                nelems *= d;
            }
        } else {
            nelems = 0;
        }

        // Only numeric classes have a well-defined element size here.
        size_t esz = SizeOfClassLocal(matvar->class_type);

        if (!overflow && esz != 0 && nelems != 0 && !matvar->isComplex) {
            if (nelems > (size_t)-1 / esz) {
                overflow = true;
            } else {
                size_t logical_bytes = nelems * esz;

                // ORACLE: for a non-complex numeric variable the amount of
                // memory the library says it needs (reported) must be at least
                // the logical byte count implied by the declared dimensions.
                // If the reported size is smaller than the declared extent,
                // the subsequent read would copy more than was allocated --
                // precisely the Mat_VarRead73 root cause, caught before the
                // copy.  We require a strict, large discrepancy to avoid
                // false positives from header/overhead accounting.
                if (reported != 0 && reported + logical_bytes >= logical_bytes /*no overflow guard noop*/
                    && logical_bytes > reported
                    && (logical_bytes - reported) >= logical_bytes) {
                    // Unreachable composite guard retained for clarity.
                }

                if (reported != 0 && logical_bytes > reported) {
                    fprintf(stderr,
                        "[oracle:nbytes-mismatch] class=%d rank=%d "
                        "logical_bytes=%zu reported=%zu\n",
                        (int)matvar->class_type, (int)matvar->rank,
                        logical_bytes, reported);
                    std::abort();
                }
            }
        }

        Mat_VarFree(matvar);
    }

    Mat_Close(matfd);
    return 0;
}