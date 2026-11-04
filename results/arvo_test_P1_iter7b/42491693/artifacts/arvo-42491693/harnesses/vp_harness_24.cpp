#include <cstddef>
#include <cstdint>
#include <cstdlib>

#include "fuzzer_temp_file.h"
#include "matio_wrap.h"

// Reach Mat_H5ReadNextReferenceData via the by-name public read path:
//   Mat_Open -> Mat_GetDir -> Mat_VarRead(mat,name)
//     -> Mat_VarReadInfo -> ReadData -> Mat_VarRead73 -> Mat_H5ReadNextReferenceData
// This is the H5 route (read-by-name), a public entry point the reference
// harness and the accepted set do not call.
//
// We keep the reference harness's byte-to-API mapping EXACTLY: the whole
// (data,size) buffer is handed to Mat_Open through a temporary file, with no
// prefix consumed and no re-encoding, so the recorded PoC stays valid as a seed.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    FuzzerTemporaryFile temp_file(data, size);

    mat_t *mat = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (mat == nullptr)
        return 0;

    // Enumerate the directory.  Mat_GetDir populates and owns the name array.
    size_t n = 0;
    char **dir = Mat_GetDir(mat, &n);

    if (dir != nullptr && n > 0) {
        // Drive the by-name read path for each directory entry.  Mat_VarRead
        // runs Mat_VarReadInfo -> ReadData -> Mat_VarRead73 which, for a
        // MAT_C_CELL / reference-group variable, recurses into
        // Mat_H5ReadNextReferenceData and dereferences cells[i]->internal->id
        // without a NULL check -- the sibling route we want.
        for (size_t i = 0; i < n; i++) {
            if (dir[i] == nullptr)
                continue;
            matvar_t *matvar = Mat_VarRead(mat, dir[i]);
            if (matvar != nullptr) {
                // Exercise the sizing accessor on the fully-read variable.
                Mat_VarGetSize(matvar);
                Mat_VarFree(matvar);
            }
        }
    }

    Mat_Close(mat);
    return 0;
}