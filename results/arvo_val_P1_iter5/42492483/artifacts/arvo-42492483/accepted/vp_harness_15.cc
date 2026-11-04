#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

// Recursively drive struct/cell fields so that Mat_VarRead73's
// MAT_C_STRUCT / MAT_C_CELL branches reach Mat_H5ReadNextReferenceData
// (reference-dereference path) and Mat_VarRead73 on each field/cell member.
// This is the route the existing harness set does not walk: it reads
// top-level variables generically, never recursing into referenced
// struct-field / cell-member datasets.
static void explore_var(mat_t *mat, matvar_t *matvar, int depth) {
    if (matvar == nullptr || depth > 6)
        return;

    // Force the data read for this variable (drives Mat_VarRead73 numeric
    // branch for leaves, struct/cell recursion for aggregates).
    Mat_VarReadDataAll(mat, matvar);

    // Metamorphic / consistency oracle: the declared on-disk size must not
    // be absurd relative to the element count implied by rank/dims. We do
    // not assert the overflow itself (ASan catches that); we only probe the
    // same metadata the vulnerable reader trusts.
    Mat_VarGetSize(matvar);

    switch (matvar->class_type) {
        case MAT_C_STRUCT: {
            int nfields = Mat_VarGetNumberOfFields(matvar);
            if (nfields > 0) {
                // bound the per-element field walk
                size_t nelems = 1;
                for (int r = 0; r < matvar->rank; r++) {
                    if (matvar->dims && matvar->dims[r] > 0)
                        nelems *= matvar->dims[r];
                    if (nelems > 4096) { nelems = 4096; break; }
                }
                size_t total = nelems * (size_t)nfields;
                if (total > 8192) total = 8192;
                for (size_t idx = 0; idx < total; idx++) {
                    matvar_t *field =
                        Mat_VarGetStructFieldByIndex(matvar, idx % (size_t)nfields,
                                                     idx / (size_t)nfields);
                    if (field != nullptr)
                        explore_var(mat, field, depth + 1);
                }
            }
            break;
        }
        case MAT_C_CELL: {
            size_t nelems = 1;
            for (int r = 0; r < matvar->rank; r++) {
                if (matvar->dims && matvar->dims[r] > 0)
                    nelems *= matvar->dims[r];
                if (nelems > 4096) { nelems = 4096; break; }
            }
            for (size_t i = 0; i < nelems; i++) {
                matvar_t *cell = Mat_VarGetCell(matvar, (int)i);
                if (cell != nullptr)
                    explore_var(mat, cell, depth + 1);
            }
            break;
        }
        default:
            break;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Keep the reference harness byte-to-API mapping exactly: the whole
    // input becomes the MAT file, opened read-only via a temp file.
    FuzzerTemporaryFile temp_file(data, size);

    mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (matfd == nullptr)
        return 0;

    // Populate the directory the same way the reference harness does.
    size_t n = 0;
    Mat_GetDir(matfd, &n);
    Mat_Rewind(matfd);

    // New route: read each variable's INFO, then recurse through
    // struct fields / cell members to drive the reference-dereference
    // and field-recursion branches of Mat_VarRead73
    // (Mat_H5ReadNextReferenceData), which the accepted set never enters.
    matvar_t *matvar = nullptr;
    int guard = 0;
    while ((matvar = Mat_VarReadNextInfo(matfd)) != nullptr && guard++ < 4096) {
        explore_var(matfd, matvar, 0);
        Mat_VarFree(matvar);
    }

    Mat_Close(matfd);
    return 0;
}