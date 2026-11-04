#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include "fuzzer_temp_file.h"
#include "matio_wrap.h"

// Distinct route into Mat_VarRead73 / Mat_H5ReadNextReferenceData:
// Instead of Mat_VarReadNextInfo + Mat_VarReadDataAll (the reference path),
// enumerate variable names via Mat_GetDir and read each one by NAME via
// Mat_VarRead, which internally does ReadInfo + ReadData in one public call.
// This drives the same parsed HDF5 state into the crash region through a
// different public entry point and call ordering.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    FuzzerTemporaryFile temp_file(data, size);

    mat_t* mat = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (mat == nullptr) {
        return 0;
    }

    // Public directory enumeration: distinct entry point that populates and
    // returns the list of variable names present in the file.
    size_t n = 0;
    char** dir = Mat_GetDir(mat, &n);

    if (dir != nullptr && n > 0) {
        // Drive each named variable through Mat_VarRead (by name), which is
        // the "read info + read all data" public API — a different call
        // sequence than the reference harness's NextInfo/ReadDataAll split,
        // but it still funnels into Mat_VarRead73 -> Mat_H5ReadNextReferenceData.
        for (size_t i = 0; i < n; i++) {
            if (dir[i] == nullptr)
                continue;

            Mat_Rewind(mat);

            matvar_t* var = Mat_VarRead(mat, dir[i]);
            if (var != nullptr) {
                // Exercise size/accessor paths on the fully-read variable.
                Mat_VarGetSize(var);

                // If it's a cell, poke a couple of cell elements through the
                // public cell accessor (another route touching read data).
                if (var->class_type == MAT_C_CELL) {
                    size_t ncells = 0;
                    if (var->rank > 0 && var->dims != nullptr) {
                        ncells = 1;
                        for (int r = 0; r < var->rank; r++)
                            ncells *= var->dims[r];
                    }
                    if (ncells > 64)
                        ncells = 64;
                    for (size_t c = 0; c < ncells; c++) {
                        matvar_t* cell = Mat_VarGetCell(var, (int)c);
                        if (cell != nullptr)
                            Mat_VarGetSize(cell);
                    }
                }

                Mat_VarFree(var);
            }
        }
    }

    // Fallback / additional coverage: also walk the generic NextInfo path once
    // after the name-based reads, exercising re-entrant use of the same file.
    Mat_Rewind(mat);
    matvar_t* nextvar = nullptr;
    int guard = 0;
    while (guard++ < 256 && (nextvar = Mat_VarReadNextInfo(mat)) != nullptr) {
        Mat_VarReadInfo(mat, nextvar->name ? nextvar->name : "");
        Mat_VarFree(nextvar);
    }

    Mat_Close(mat);
    return 0;
}