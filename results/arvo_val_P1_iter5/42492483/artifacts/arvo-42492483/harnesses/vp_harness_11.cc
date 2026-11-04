#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

// H1: drive MAT v7.3 (HDF5) variables through the full read path so that the
// MAT_C_CHAR branch of Mat_VarRead73 (and, for struct/cell members, the
// Mat_H5ReadNextReferenceData reference-dereference path) is exercised.
//
// The reference harness used Mat_VarReadNextInfo + Mat_VarReadDataAll. To open
// a NEW route while preserving the PoC byte-to-API mapping (whole buffer ->
// temp file -> Mat_Open), this harness additionally:
//   - uses Mat_VarReadNext (full read in one call, a different entry point),
//   - walks struct fields via Mat_VarGetStructFieldnames /
//     Mat_VarGetNumberOfFields / Mat_VarGetStructFieldByIndex and re-reads
//     each field with Mat_VarReadDataAll, pushing char-class and referenced
//     datasets through Mat_VarRead73 / Mat_H5ReadNextReferenceData,
//   - walks cell elements via Mat_VarGetCell.

static void explore_var(mat_t *mat, matvar_t *var, int depth);

static void explore_struct(mat_t *mat, matvar_t *var, int depth)
{
    if (depth > 4 || var == nullptr)
        return;

    unsigned nfields = Mat_VarGetNumberOfFields(var);
    char * const *names = Mat_VarGetStructFieldnames(var);
    (void)names;

    if (nfields == 0)
        return;

    /* number of struct elements = product of dims */
    size_t nelems = 1;
    if (var->rank > 0 && var->dims != nullptr) {
        for (int d = 0; d < var->rank; d++) {
            if (var->dims[d] == 0) { nelems = 0; break; }
            nelems *= var->dims[d];
        }
    }
    if (nelems == 0)
        nelems = 1;
    /* clamp iteration so we stay fast */
    if (nelems > 64)
        nelems = 64;

    for (size_t e = 0; e < nelems; e++) {
        for (unsigned f = 0; f < nfields && f < 256; f++) {
            matvar_t *field =
                Mat_VarGetStructFieldByIndex(var, f, e);
            if (field == nullptr)
                continue;
            /* Force the field's data through the HDF5 read path; for v7.3
             * referenced members this reaches Mat_H5ReadNextReferenceData,
             * and for char-class members the MAT_C_CHAR branch of
             * Mat_VarRead73. */
            Mat_VarReadDataAll(mat, field);
            explore_var(mat, field, depth + 1);
        }
    }
}

static void explore_cell(mat_t *mat, matvar_t *var, int depth)
{
    if (depth > 4 || var == nullptr)
        return;

    size_t nelems = 1;
    if (var->rank > 0 && var->dims != nullptr) {
        for (int d = 0; d < var->rank; d++) {
            if (var->dims[d] == 0) { nelems = 0; break; }
            nelems *= var->dims[d];
        }
    }
    if (nelems > 64)
        nelems = 64;

    for (size_t i = 0; i < nelems; i++) {
        matvar_t *cell = Mat_VarGetCell(var, (int)i);
        if (cell == nullptr)
            continue;
        Mat_VarReadDataAll(mat, cell);
        explore_var(mat, cell, depth + 1);
    }
}

static void explore_var(mat_t *mat, matvar_t *var, int depth)
{
    if (var == nullptr || depth > 4)
        return;

    switch (var->class_type) {
        case MAT_C_STRUCT:
            explore_struct(mat, var, depth);
            break;
        case MAT_C_CELL:
            explore_cell(mat, var, depth);
            break;
        default:
            /* MAT_C_CHAR and numeric classes: already read via
             * Mat_VarReadDataAll / Mat_VarReadNext at the caller. */
            break;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Preserve the reference harness's byte-to-API mapping exactly: the whole
     * (data, size) buffer becomes the MAT file contents; the recorded PoC is a
     * valid seed. */
    FuzzerTemporaryFile temp_file(data, size);

    mat_t *mat = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (mat == nullptr)
        return 0;

    size_t n = 0;
    Mat_GetDir(mat, &n);
    Mat_Rewind(mat);

    /* New route: Mat_VarReadNext performs the full (info + data) read in one
     * call -- a different public entry point into Mat_VarRead73 than the
     * reference harness's VarReadNextInfo+VarReadDataAll pair. For char-class
     * top-level variables this drives the MAT_C_CHAR branch directly; for
     * struct/cell variables we then descend through the field/cell APIs to
     * reach the reference-dereference path (Mat_H5ReadNextReferenceData) and
     * char-class member datasets. */
    matvar_t *var = nullptr;
    int guard = 0;
    while (guard++ < 4096 && (var = Mat_VarReadNext(mat)) != nullptr) {
        /* Ensure data is materialised even for aggregate classes. */
        Mat_VarReadDataAll(mat, var);
        explore_var(mat, var, 0);
        Mat_VarGetSize(var);
        Mat_VarFree(var);
    }

    Mat_Close(mat);
    return 0;
}