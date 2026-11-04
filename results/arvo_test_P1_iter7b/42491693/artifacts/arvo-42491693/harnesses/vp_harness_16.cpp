#include <cstddef>
#include <cstdint>
#include <cstdlib>

#include "fuzzer_temp_file.h"
#include "matio_wrap.h"

// Additional matio public API for the H5 (read-by-name) route.
#include "matio.h"

// H5: Mat_VarRead(mat, name) — the read-by-name public entry that reaches
// ReadData -> Mat_VarRead73 -> Mat_H5ReadNextReferenceData through
// Mat_VarReadInfo-produced state, a route distinct from the reference
// harness's Mat_VarReadNextInfo + Mat_VarReadDataAll loop.
//
// We keep the reference harness's exact byte-to-API mapping: the raw
// (data, size) bytes become the MAT file via FuzzerTemporaryFile and are
// handed to Mat_Open unchanged. Then we explore by enumerating directory
// names with Mat_GetDir and driving each through Mat_VarRead(mat, name).
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    FuzzerTemporaryFile temp_file(data, size);

    mat_t *mat = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (mat == nullptr) {
        return 0;
    }

    // Enumerate variable names and drive the read-by-name public path.
    size_t n = 0;
    char **dir = Mat_GetDir(mat, &n);
    if (dir != nullptr) {
        for (size_t i = 0; i < n; i++) {
            if (dir[i] == nullptr) {
                continue;
            }
            // Mat_VarRead -> Mat_VarReadInfo -> ReadData -> Mat_VarRead73
            // -> Mat_H5ReadNextReferenceData (the targeted region).
            matvar_t *matvar = Mat_VarRead(mat, dir[i]);
            if (matvar != nullptr) {
                Mat_VarFree(matvar);
            }
        }
    }

    Mat_Close(mat);
    return 0;
}