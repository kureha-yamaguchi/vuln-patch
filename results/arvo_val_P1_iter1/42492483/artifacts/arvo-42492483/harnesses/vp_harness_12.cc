#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>
#include "fuzzer_temp_file.h"
#include "matio.h"

#include <cstdio>
#include <cstring>

// Sibling-bug probe for the HDF5/matio MAT 7.3 read path.
//
// Root cause (from the crash report): Mat_VarRead73 computes matvar->nbytes
// from the variable's declared class/dims (Mat_SizeOfClass * nelems), then
// allocates matvar->data of that many bytes and calls into H5Dread. HDF5,
// however, drives the copy from the *dataset layout stored in the file*
// (H5O_layout_copy -> H5D__compact_readvv -> memcpy of 201326594 bytes).
// When the file-declared layout disagrees with matio's recomputed nbytes,
// memcpy walks off the heap buffer.
//
// The already-walked path reaches this via the generic
// Mat_VarReadDataAll loop. Here we instead:
//   (a) exercise OTHER public entry points / metadata queries first
//       (Mat_VarReadInfo by name, Mat_VarGetSize, Mat_VarGetNumberOfFields,
//        field-name queries, Mat_CalcSubscripts) so coverage before any
//        crashing call is new, and
//   (b) add a tagged metamorphic oracle that NO sanitizer performs:
//       after reading only the *info* of a variable (no data copy), the
//       byte count implied by (dims * sizeof(class)) must agree with
//       what matio reports via Mat_VarGetSize. A disagreement means the
//       library's own size accounting is inconsistent -- exactly the
//       precondition that lets the H5Dread memcpy overrun. We report it
//       BEFORE triggering the actual data read, so on a fixed build the
//       oracle still runs.

static size_t SizeOfClass(enum matio_classes ct)
{
    switch (ct) {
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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // Same bytes-to-API mapping as the reference harness: write raw input
    // to a temp file and open it as a MAT file.
    FuzzerTemporaryFile temp_file(data, size);

    mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (matfd == nullptr) {
        return 0;
    }

    // ---- EXPLORE BEFORE ANCHOR -----------------------------------------
    // Enumerate directory names, then re-open variables by name via the
    // info-only entry point. This drives H5Gopen/H5Dopen/Mat_H5ReadDims and
    // the size-accounting code (SafeMulDims/Mat_SizeOfClass) WITHOUT copying
    // dataset bytes, so the oracle below can run on the PoC before the
    // original crash site is ever touched.
    size_t ndir = 0;
    char **dir = Mat_GetDir(matfd, &ndir);
    if (dir != nullptr) {
        for (size_t i = 0; i < ndir; i++) {
            if (dir[i] == nullptr)
                continue;

            matvar_t *info = Mat_VarReadInfo(matfd, dir[i]);
            if (info == nullptr)
                continue;

            // Metadata-only queries (no dataset data read yet).
            (void)Mat_VarGetNumberOfFields(info);

            char * const *fieldnames = Mat_VarGetStructFieldnames(info);
            (void)fieldnames;

            // Compute the size matio itself reports from the parsed info.
            size_t reported = Mat_VarGetSize(info);

            // ---- ORACLE ----------------------------------------------------
            // For the numeric scalar classes, nbytes should equal
            // prod(dims) * sizeof(class). If matio's own reported size does
            // not match the independently recomputed element count * element
            // size, its internal accounting is inconsistent -- the exact
            // mismatch that lets the later H5Dread memcpy overrun.
            size_t elem = SizeOfClass(info->class_type);
            if (elem != 0 && info->rank > 0 && info->dims != nullptr &&
                reported != 0) {

                size_t nelems = 1;
                int overflow = 0;
                for (int d = 0; d < info->rank; d++) {
                    size_t dim = info->dims[d];
                    if (dim != 0 && nelems > (SIZE_MAX / dim)) {
                        overflow = 1;
                        break;
                    }
                    nelems *= dim;
                }

                if (!overflow && nelems != 0 &&
                    nelems <= (SIZE_MAX / elem)) {
                    size_t expected_data = nelems * elem;
                    // Mat_VarGetSize counts data + struct/overhead; for a
                    // plain numeric (non-complex, non-struct/cell) variable
                    // the data portion must be at least expected_data.
                    if (info->class_type != MAT_C_STRUCT &&
                        info->class_type != MAT_C_CELL &&
                        !info->isComplex) {
                        if (reported < expected_data) {
                            fprintf(stderr,
                                "[oracle:nbytes_mismatch] class=%d rank=%d "
                                "reported_size=%zu expected_data>=%zu\n",
                                (int)info->class_type, info->rank,
                                reported, expected_data);
                            std::abort();
                        }
                    }
                }
            }

            Mat_VarFree(info);
        }
    }

    // ---- ANCHOR --------------------------------------------------------
    // Now walk the full read path (this is where the original memcpy
    // overflow lives on the vulnerable build). On a fixed build this runs
    // to completion and lets the fuzzer explore further.
    Mat_Rewind(matfd);
    matvar_t *matvar = nullptr;
    while ((matvar = Mat_VarReadNextInfo(matfd)) != nullptr) {
        Mat_VarReadDataAll(matfd, matvar);
        Mat_VarGetSize(matvar);
        Mat_VarFree(matvar);
    }

    Mat_Close(matfd);
    return 0;
}