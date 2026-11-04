#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

// H2 harness: drive the MAT 7.3 / HDF5 struct & cell reference-data read path.
//
// The reference harness opens the file, iterates Mat_VarReadNextInfo, calls
// Mat_VarReadDataAll (which for MAT_C_STRUCT / MAT_C_CELL recurses into
// Mat_VarRead73 -> Mat_H5ReadNextReferenceData -> Mat_VarRead73 -> H5Dread),
// and frees the variable.
//
// We keep the exact byte-to-API mapping (data, size) -> temp file ->
// Mat_Open, so the recorded PoC still triggers. The only divergence is that
// we exercise Mat_VarReadDataAll and additionally read named/indexed
// sub-variables to drive more of the reference-dataset read path, while
// NOT calling Mat_VarFree on child pointers we do not own.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Same byte-to-API mapping as the reference harness: whole input -> file.
    FuzzerTemporaryFile temp_file(data, size);

    mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (matfd == nullptr) {
        return 0;
    }

    size_t n = 0;
    Mat_GetDir(matfd, &n);
    Mat_Rewind(matfd);

    // Iterate all variables, reading their full data (this is the path that
    // drives Mat_VarRead73 and, for struct/cell members with hdf5_ref>0,
    // Mat_H5ReadNextReferenceData).
    matvar_t *matvar = nullptr;
    while ((matvar = Mat_VarReadNextInfo(matfd)) != nullptr) {
        // This drives Mat_VarRead73 -> (struct/cell) -> Mat_H5ReadNextReferenceData
        // -> Mat_VarRead73 -> H5Dread along the compact/contig read path.
        Mat_VarReadDataAll(matfd, matvar);

        // Explore: for struct variables, pull named fields; for cell
        // variables, pull indexed cells. These accessors return pointers the
        // library still owns (sub-variables inside matvar's data array), so we
        // do NOT free them. Reading them again can re-drive the reference-data
        // read path for siblings.
        if (matvar->class_type == MAT_C_STRUCT && matvar->data != nullptr) {
            char *const *fieldnames = Mat_VarGetStructFieldnames(matvar);
            int nfields = Mat_VarGetNumberOfFields(matvar);
            for (int f = 0; f < nfields && fieldnames != nullptr; ++f) {
                if (fieldnames[f] == nullptr)
                    continue;
                matvar_t *field = Mat_VarGetStructFieldByName(matvar,
                                                              fieldnames[f], 0);
                if (field != nullptr) {
                    // Re-drive the read for this field (library owns it).
                    Mat_VarReadDataAll(matfd, field);
                }
            }
        } else if (matvar->class_type == MAT_C_CELL && matvar->data != nullptr) {
            // Walk a bounded number of cells; Mat_VarGetCell returns
            // library-owned pointers (do not free).
            for (int ci = 0; ci < 64; ++ci) {
                matvar_t *cell = Mat_VarGetCell(matvar, ci);
                if (cell == nullptr)
                    break;
                Mat_VarReadDataAll(matfd, cell);
            }
        }

        // Free only the top-level variable we own.
        Mat_VarFree(matvar);
        matvar = nullptr;
    }

    Mat_Close(matfd);

    return 0;
}