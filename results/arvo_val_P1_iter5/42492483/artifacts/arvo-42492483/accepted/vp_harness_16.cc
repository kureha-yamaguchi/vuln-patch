#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

// Recursively walk struct/cell containers so that reading a field/cell whose
// internal dataset is a reference drives Mat_VarRead73 -> Mat_H5ReadNextReferenceData.
// This is the assigned H3 route: the reference-dereference path for struct/cell
// member datasets, distinct from the top-level numeric read the PoC exercises.
static void walk(mat_t *mat, matvar_t *var, int depth) {
    if (var == nullptr || depth > 6)
        return;

    // Force the data (and for containers, the member datasets) to be read.
    // For MAT_C_STRUCT/MAT_C_CELL this reaches Mat_VarRead73's struct/cell
    // branch, which calls Mat_H5ReadNextReferenceData for reference datasets.
    Mat_VarReadDataAll(mat, var);

    switch (var->class_type) {
        case MAT_C_STRUCT: {
            // Enumerate fields via the public accessors (route not yet
            // exercised for the deref path): each field is itself a matvar
            // whose data may be a dataset of object references.
            unsigned int nfields = Mat_VarGetNumberOfFields(var);
            char * const *names = Mat_VarGetStructFieldnames(var);
            (void)names;

            // dims product bounds how many struct elements exist.
            size_t nelems = 1;
            for (int r = 0; r < var->rank; r++) {
                if (var->dims[r] == 0) { nelems = 0; break; }
                nelems *= var->dims[r];
            }
            if (nelems > 4096) nelems = 4096;

            for (size_t e = 0; e < nelems; e++) {
                for (unsigned int f = 0; f < nfields; f++) {
                    matvar_t *field =
                        Mat_VarGetStructFieldByIndex(var, (size_t)f, e);
                    // Do NOT free: the container still owns these children.
                    walk(mat, field, depth + 1);
                }
            }
            break;
        }
        case MAT_C_CELL: {
            size_t ncells = 1;
            for (int r = 0; r < var->rank; r++) {
                if (var->dims[r] == 0) { ncells = 0; break; }
                ncells *= var->dims[r];
            }
            if (ncells > 4096) ncells = 4096;

            for (size_t c = 0; c < ncells; c++) {
                matvar_t *cell = Mat_VarGetCell(var, (int)c);
                walk(mat, cell, depth + 1);
            }
            break;
        }
        default:
            break;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 16)
        return 0;

    // Same bytes-to-API mapping as the reference harness: hand the whole
    // fuzz buffer to Mat_Open via a temp file. The PoC (a v7.3/HDF5 MAT file)
    // remains a valid seed; libFuzzer mutations vary the embedded HDF5
    // dataset layout/dims/class fields that control the overflow.
    FuzzerTemporaryFile temp_file(data, size);

    mat_t *mat = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (mat == nullptr)
        return 0;

    // Establish the directory so variable names/indices resolve.
    size_t ndir = 0;
    Mat_GetDir(mat, &ndir);
    Mat_Rewind(mat);

    // Drive the reference-dereference route: read each top-level variable's
    // *info*, then recurse through its struct fields / cell elements. For a
    // MAT_C_STRUCT/MAT_C_CELL whose members are stored as reference datasets,
    // this is what makes Mat_VarRead73 call Mat_H5ReadNextReferenceData and
    // ultimately H5Dread on the member dataset -- the H3 sibling path.
    matvar_t *var = nullptr;
    int guard = 0;
    while ((var = Mat_VarReadNextInfo(mat)) != nullptr && guard < 1024) {
        guard++;
        walk(mat, var, 0);
        Mat_VarGetSize(var);
        Mat_VarFree(var);
    }

    Mat_Close(mat);
    return 0;
}