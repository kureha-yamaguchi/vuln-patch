#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

// This harness opens a NEW route into Mat_VarRead73 / Mat_H5ReadNextReferenceData:
// instead of only calling Mat_VarReadDataAll on the top-level variable (as the
// reference harness does), it reads *info* first, then recursively descends into
// struct fields and cell contents, forcing a data read of each sub-variable.
//
// The reference harness reads the top-level variable in one shot; the MAT_C_STRUCT
// and MAT_C_CELL branches of Mat_VarRead73 dispatch to Mat_VarRead73 on each field
// and to Mat_H5ReadNextReferenceData for datasets of references. Driving reads at
// the field granularity (via the public Mat_VarGetStructFieldByIndex /
// Mat_GetFieldNames / Mat_VarGetCell accessors) exercises those inner dispatch
// paths directly, so the same oversized-layout memcpy root cause can surface at a
// different innermost field than the top-level anchor.

static void descend_and_read(mat_t *mat, matvar_t *var, int depth);

static void read_field(mat_t *mat, matvar_t *field, int depth)
{
    if (field == nullptr)
        return;

    // Force the data for this field to be materialized. On an HDF5-backed file
    // this drives Mat_VarRead73 for the field, i.e. the same region as the anchor.
    Mat_VarReadDataAll(mat, field);
    Mat_VarGetSize(field);

    descend_and_read(mat, field, depth);
}

static void descend_and_read(mat_t *mat, matvar_t *var, int depth)
{
    if (var == nullptr || depth > 6)
        return;

    switch (var->class_type) {
        case MAT_C_STRUCT: {
            // Walk struct fields by index via the public accessor.
            unsigned nfields = Mat_VarGetNumberOfFields(var);
            size_t nelems = 1;
            for (int i = 0; i < var->rank; i++)
                nelems *= (size_t)var->dims[i];
            if (nfields == 0)
                break;
            // Bound the iteration to avoid pathological runtime but still probe
            // multiple field indices.
            size_t total = nelems * (size_t)nfields;
            if (total > 4096)
                total = 4096;
            for (size_t idx = 0; idx < total; idx++) {
                matvar_t *field =
                    Mat_VarGetStructFieldByIndex(var, (size_t)(idx % nfields),
                                                 idx / nfields);
                read_field(mat, field, depth + 1);
            }
            break;
        }
        case MAT_C_CELL: {
            size_t nelems = 1;
            for (int i = 0; i < var->rank; i++)
                nelems *= (size_t)var->dims[i];
            if (nelems > 4096)
                nelems = 4096;
            for (size_t idx = 0; idx < nelems; idx++) {
                matvar_t *cell = Mat_VarGetCell(var, (int)idx);
                read_field(mat, cell, depth + 1);
            }
            break;
        }
        default:
            break;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // Same bytes-to-API mapping as the reference harness: raw file bytes.
    FuzzerTemporaryFile temp_file(data, size);

    mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (matfd == nullptr)
        return 0;

    size_t n = 0;
    Mat_GetDir(matfd, &n);
    Mat_Rewind(matfd);

    matvar_t *matvar = nullptr;
    while ((matvar = Mat_VarReadNextInfo(matfd)) != nullptr) {
        // Read the top-level variable's data (anchor path), then descend into
        // its struct/cell children and force per-field reads — a route the
        // generic harness does not take.
        Mat_VarReadDataAll(matfd, matvar);
        Mat_VarGetSize(matvar);

        descend_and_read(matfd, matvar, 0);

        Mat_VarFree(matvar);
    }

    Mat_Close(matfd);
    return 0;
}