#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

// H6: Mat_VarFree on a struct/cell variable whose declared dims / num_fields
// exceed the stored field/cell pointer array.
//
// Anchor: keep the reference harness byte-to-API mapping exactly so the recorded
// PoC still drives Mat_VarReadNextInfo + Mat_VarReadDataAll into Mat_VarRead73
// (the known crash site) on the vulnerable build.
//
// Explore: before reaching the anchored full read, walk every variable's struct
// fields and cells explicitly via Mat_VarGetStructFieldByName / Mat_VarGetCell,
// so that when Mat_VarFree later iterates nelems_x_nfields over the field array
// (using SafeMulDims over matvar->dims and matvar->internal->num_fields), the
// same "trust dims/num_fields match the real pointer array" assumption is
// exercised along a fully-materialised path.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Same byte-to-API mapping as the reference harness: whole input -> temp
    // file -> Mat_Open. No prefix consumed, no re-encoding.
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
        // ---- Anchor: this is the call that drives Mat_VarRead73 (and the
        // ---- contig/compact H5Dread path) that the recorded PoC crashes in.
        Mat_VarReadDataAll(matfd, matvar);

        // ---- Explore: drive the struct/cell field/cell pointer arrays, which
        // ---- is the state Mat_VarFree later iterates over using SafeMulDims /
        // ---- num_fields. This reaches the sibling site's count logic via
        // ---- public accessors no accepted harness used on a fully-read var
        // ---- the same way.
        if (matvar->class_type == MAT_C_STRUCT) {
            int nfields = Mat_VarGetNumberOfFields(matvar);
            char *const *names = Mat_VarGetStructFieldnames(matvar);
            if (names != nullptr && nfields > 0) {
                for (int f = 0; f < nfields; f++) {
                    if (names[f] == nullptr)
                        continue;
                    // Index 0 struct element by name: touches the field pointer
                    // array under the num_fields count.
                    matvar_t *field =
                        Mat_VarGetStructFieldByName(matvar, names[f], 0);
                    (void)field;
                }
            }
        } else if (matvar->class_type == MAT_C_CELL) {
            // Walk cell slots by index. The library computes the cell count the
            // same way Mat_VarFree will (SafeMulDims over dims); indexing here
            // drives the same count/array-size relationship.
            for (int c = 0; c < 64; c++) {
                matvar_t *cell = Mat_VarGetCell(matvar, c);
                if (cell == nullptr)
                    break;
            }
        }

        Mat_VarGetSize(matvar);

        // ---- Sibling site under test: Mat_VarFree walks the field/cell array
        // ---- using nelems (SafeMulDims over dims) * num_fields, trusting it
        // ---- matches the allocated pointer array. This is legitimate API use
        // ---- on a library-owned matvar.
        Mat_VarFree(matvar);
    }

    Mat_Close(matfd);
    return 0;
}