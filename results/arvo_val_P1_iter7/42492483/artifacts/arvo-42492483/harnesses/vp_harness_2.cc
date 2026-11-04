#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

// H2: Mat_H5ReadNextReferenceData.
//
// The PoC is a MAT 7.3 (HDF5) file. The reference harness turns (data,size)
// into a temp file and opens it with Mat_Open. We keep that exact bytes->API
// mapping so the recorded PoC remains a valid seed, then diverge by driving
// the parsed state deeper: for every top-level variable we read all data
// (which, for a MAT_C_STRUCT / MAT_C_CELL variable whose field/cell entries
// carry hdf5_ref>0, drives Mat_VarRead73's struct/cell branch into
// Mat_H5ReadNextReferenceData), and we also recurse manually into the struct
// fields and cell contents to exercise additional reference-dataset read
// paths. Any mismatch between the field matvar metadata (dims/nbytes) and the
// actual HDF5 reference target layout overflows in the same contig/compact
// read path the PoC hit.

static void drive_matvar(mat_t *mat, matvar_t *var, int depth);

static void drive_children(mat_t *mat, matvar_t *var, int depth) {
    if (var == nullptr || depth > 8)
        return;

    switch (var->class_type) {
        case MAT_C_STRUCT: {
            // Walk struct fields by index; each field may be a reference
            // dataset driving Mat_H5ReadNextReferenceData.
            int nfields = Mat_VarGetNumberOfFields(var);
            if (nfields > 0) {
                char * const *names = Mat_VarGetStructFieldnames(var);
                if (names != nullptr) {
                    for (int i = 0; i < nfields; i++) {
                        if (names[i] == nullptr)
                            continue;
                        // index 0 = first element of struct array
                        matvar_t *field = Mat_VarGetStructFieldByName(
                            var, names[i], 0);
                        drive_matvar(mat, field, depth + 1);
                    }
                }
            }
            break;
        }
        case MAT_C_CELL: {
            // Iterate cell contents one at a time.
            for (int i = 0;; i++) {
                matvar_t *cell = Mat_VarGetCell(var, i);
                if (cell == nullptr)
                    break;
                drive_matvar(mat, cell, depth + 1);
                if (i > 4096)
                    break;
            }
            break;
        }
        default:
            break;
    }
}

static void drive_matvar(mat_t *mat, matvar_t *var, int depth) {
    if (var == nullptr || depth > 8)
        return;

    // Force the data (and reference) read path for this variable.
    Mat_VarReadDataAll(mat, var);
    Mat_VarGetSize(var);

    // Recurse into aggregate children to open more reference read routes.
    drive_children(mat, var, depth);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Keep the reference harness's bytes->API mapping: write (data,size)
    // verbatim to a temp file and open it, so the PoC seeds this harness.
    FuzzerTemporaryFile temp_file(data, size);

    mat_t *mat = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (mat == nullptr)
        return 0;

    size_t n = 0;
    Mat_GetDir(mat, &n);
    Mat_Rewind(mat);

    matvar_t *var = nullptr;
    while ((var = Mat_VarReadNextInfo(mat)) != nullptr) {
        drive_matvar(mat, var, 0);
        Mat_VarFree(var);
    }

    Mat_Close(mat);
    return 0;
}