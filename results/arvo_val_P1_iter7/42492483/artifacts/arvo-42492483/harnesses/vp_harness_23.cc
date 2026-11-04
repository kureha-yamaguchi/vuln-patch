#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

// H6: drive a struct/cell matvar through Mat_VarReadNext (full read: info+data
// in one call, a different public entry point than the reference harness's
// split Mat_VarReadNextInfo/Mat_VarReadDataAll), walk its field/cell children,
// then let Mat_VarFree's SafeMulDims/SafeMul-driven traversal over
// num_fields/dims run against the actual allocated field/cell pointer array.
//
// The byte-to-API mapping for the recorded PoC is preserved exactly: the whole
// (data, size) buffer is written to a temp file and opened with
// Mat_Open(..., MAT_ACC_RDONLY), identical to the reference harness. The
// exploration happens around that anchor via Mat_VarReadNext and the
// struct/cell field accessors, so on a fixed build the fuzzer continues to
// explore this route.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Keep the reference harness's byte-to-API mapping: raw bytes -> temp file.
    FuzzerTemporaryFile temp_file(data, size);

    mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (matfd == nullptr) {
        return 0;
    }

    // Exercise the directory + rewind path first (same as reference).
    size_t n = 0;
    Mat_GetDir(matfd, &n);
    Mat_Rewind(matfd);

    // NEW ROUTE: Mat_VarReadNext reads BOTH the variable info and its data in a
    // single public call, so struct/cell children are populated before we reach
    // Mat_VarFree. This differs from the reference loop's split
    // Mat_VarReadNextInfo + Mat_VarReadDataAll sequencing, driving a different
    // read/populate order into the same region.
    matvar_t *matvar = nullptr;
    while ((matvar = Mat_VarReadNext(matfd)) != nullptr) {

        // Walk struct fields and cell children through the public accessors so
        // the field/cell pointer array is dereferenced before free. This is the
        // same count-vs-storage assumption Mat_VarFree's SafeMulDims/SafeMul
        // traversal relies on.
        if (matvar->class_type == MAT_C_STRUCT) {
            unsigned nfields = Mat_VarGetNumberOfFields(matvar);
            char * const *names = Mat_VarGetStructFieldnames(matvar);
            if (names != nullptr) {
                for (unsigned i = 0; i < nfields; i++) {
                    if (names[i] != nullptr) {
                        matvar_t *field =
                            Mat_VarGetStructFieldByName(matvar, names[i], 0);
                        // Touch the field's size computation (drives
                        // SafeMulDims over the field's dims).
                        if (field != nullptr) {
                            Mat_VarGetSize(field);
                        }
                    }
                }
            }
        } else if (matvar->class_type == MAT_C_CELL) {
            // Iterate cell children via the public accessor. The index range is
            // derived from the declared dims so the fuzzer can push it past the
            // real backing array; guard against absurd counts to keep per-input
            // work bounded while still exercising the boundary.
            size_t ncells = 1;
            if (matvar->dims != nullptr && matvar->rank > 0) {
                for (int d = 0; d < matvar->rank; d++) {
                    ncells *= matvar->dims[d];
                }
            } else {
                ncells = 0;
            }
            if (ncells > 4096) {
                ncells = 4096;
            }
            for (size_t i = 0; i < ncells; i++) {
                matvar_t *cell = Mat_VarGetCell(matvar, (int)i);
                if (cell != nullptr) {
                    Mat_VarGetSize(cell);
                }
            }
        }

        // Also compute the overall size (drives SafeMulDims on the parent).
        Mat_VarGetSize(matvar);

        // ANCHOR: Mat_VarFree walks fields[]/cells[] using
        // SafeMulDims(nelems) and SafeMul(nelems * num_fields), trusting the
        // declared dims/num_fields match the actual allocated pointer array.
        // A struct/cell whose declared counts exceed the stored array
        // over-reads / double-frees here along the same "trust dims/rank"
        // root cause as Mat_VarRead73.
        Mat_VarFree(matvar);
    }

    Mat_Close(matfd);
    return 0;
}