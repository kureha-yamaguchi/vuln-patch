#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

// Sibling-bug harness for the HDF5/matio heap-buffer-overflow originally
// found in Mat_VarRead73 -> H5Dread -> ... -> memcpy.
//
// Strategy:
//  - Keep the PoC bytes-to-API mapping identical to the reference harness
//    (raw bytes -> temp file -> Mat_Open), so the recorded PoC remains valid.
//  - Diverge in HOW we pull data out of each matvar: instead of only
//    Mat_VarReadDataAll, we also drive Mat_VarReadDataLinear with
//    start/stride/edge derived from the variable's own declared dims. This
//    walks a DIFFERENT entry path into ReadData/Mat_VarRead73 and the HDF5
//    scatter/gather read machinery (hyperslab selection rather than H5S_ALL),
//    so the stack to the memcpy fault differs from the already-covered path.
//  - Add tagged oracle checks that no sanitizer performs: the reported
//    nbytes of a read variable must agree with the product of its declared
//    dimensions times the element size. A mismatch is exactly the class of
//    integer/size confusion that let the oversized memcpy happen.

static size_t class_elem_size(enum matio_classes ct) {
    switch (ct) {
        case MAT_C_DOUBLE: return 8;
        case MAT_C_SINGLE: return 4;
        case MAT_C_INT64:  return 8;
        case MAT_C_UINT64: return 8;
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
    // 1) Same bytes-to-API mapping as the reference harness: raw file bytes.
    FuzzerTemporaryFile temp_file(data, size);

    mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (matfd == nullptr) {
        return 0;
    }

    size_t ndir = 0;
    Mat_GetDir(matfd, &ndir);
    Mat_Rewind(matfd);

    // One byte of the input selects a read "mode" so mutations explore
    // different entry paths into the touched region.
    unsigned mode = (size > 0) ? (data[0] & 0x3u) : 0u;

    matvar_t *matvar = nullptr;
    unsigned guard = 0;
    while ((matvar = Mat_VarReadNextInfo(matfd)) != nullptr) {
        if (++guard > 4096) {   // avoid pathological loops
            Mat_VarFree(matvar);
            break;
        }

        // Compute the expected element count from the declared dims BEFORE
        // reading, so we can cross-check after.
        size_t declared_nelems = 1;
        bool dims_ok = (matvar->rank > 0 && matvar->dims != nullptr);
        if (dims_ok) {
            for (int r = 0; r < matvar->rank; r++) {
                declared_nelems *= matvar->dims[r];
            }
        } else {
            declared_nelems = 0;
        }

        switch (mode) {
            case 0: {
                // Original generic path (anchor): read everything.
                Mat_VarReadDataAll(matfd, matvar);
                break;
            }
            case 1: {
                // Linear read of a single element: a different entry path
                // (hyperslab selection) into the HDF5 read machinery.
                if (dims_ok) {
                    int start  = 0;
                    int stride = 1;
                    int edge   = 1;
                    Mat_VarReadDataLinear(matfd, matvar, start, stride, edge);
                } else {
                    Mat_VarReadDataAll(matfd, matvar);
                }
                break;
            }
            case 2: {
                // Linear read spanning (what we believe to be) the whole
                // variable: drives the full gather/scatter path linearly.
                if (dims_ok && declared_nelems > 0) {
                    int start  = 0;
                    int stride = 1;
                    // Mat_VarReadDataLinear takes int edge; clamp.
                    size_t e = declared_nelems;
                    if (e > 0x3FFFFFFFu) e = 0x3FFFFFFFu;
                    int edge = (int)e;
                    Mat_VarReadDataLinear(matfd, matvar, start, stride, edge);
                } else {
                    Mat_VarReadDataAll(matfd, matvar);
                }
                break;
            }
            default: {
                // Read-all then a second linear touch: re-entrant use of the
                // same parsed state through a different call order.
                Mat_VarReadDataAll(matfd, matvar);
                if (dims_ok) {
                    Mat_VarReadDataLinear(matfd, matvar, 0, 1, 1);
                }
                break;
            }
        }

        // Exercise size computation path.
        Mat_VarGetSize(matvar);

        // ---- Oracle: declared size vs reported nbytes -------------------
        // For a numeric class, nbytes should equal nelems * elem_size
        // (times 2 for complex). If the library has already read data into
        // matvar->data with an nbytes that disagrees with its own declared
        // dimensions, that is the size-confusion root cause made visible
        // without relying on a sanitizer trap.
        size_t esz = class_elem_size(matvar->class_type);
        if (esz != 0 && dims_ok && declared_nelems > 0 && matvar->data != nullptr) {
            size_t expected = declared_nelems * esz;
            if (matvar->isComplex) expected *= 2;
            // Only flag when neither value overflowed obviously and they
            // genuinely disagree; library-rejected reads leave data NULL and
            // are skipped by the matvar->data != NULL guard above.
            if (matvar->nbytes != 0 &&
                expected / esz == declared_nelems * (matvar->isComplex ? 2 : 1) &&
                matvar->nbytes != expected) {
                fprintf(stderr,
                        "[oracle:nbytes-dim-mismatch] class=%d rank=%d "
                        "declared_nelems=%zu elem_size=%zu expected=%zu "
                        "nbytes=%zu complex=%d\n",
                        (int)matvar->class_type, matvar->rank,
                        declared_nelems, esz, expected,
                        (size_t)matvar->nbytes, matvar->isComplex);
                std::abort();
            }
        }

        Mat_VarFree(matvar);
    }

    Mat_Close(matfd);
    return 0;
}