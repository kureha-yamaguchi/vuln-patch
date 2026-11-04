#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "fuzzer_temp_file.h"
#include "matio_wrap.h"

// We need the matio public API declarations (Mat_Open, Mat_GetDir,
// Mat_VarRead, Mat_VarFree, Mat_Close). matio_wrap.h pulls in matio.h.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Keep the reference harness byte-to-API mapping EXACTLY: write the raw
    // fuzz bytes to a temp file and let Mat_Open parse them unchanged. This is
    // what makes the recorded PoC a valid seed (it crashes the moment the right
    // branch in Mat_H5ReadNextReferenceData is reached).
    if (size == 0)
        return 0;

    FuzzerTemporaryFile temp_file(data, size);

    mat_t *mat = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (mat == nullptr)
        return 0;

    // NEW ROUTE (H5): instead of the reference harness's
    //   Mat_VarReadNextInfo -> Mat_VarReadDataAll loop,
    // enumerate the directory and drive each variable through the public
    // read-by-name entry point Mat_VarRead(). That reaches
    //   Mat_VarRead -> ReadData -> Mat_VarRead73 -> Mat_H5ReadNextReferenceData
    // through Mat_VarReadInfo-produced state, a path no accepted harness drives.
    size_t n = 0;
    char **dir = Mat_GetDir(mat, &n);

    if (dir != nullptr && n > 0) {
        for (size_t i = 0; i < n; i++) {
            const char *name = dir[i];
            if (name == nullptr)
                continue;

            // Read-by-name: this performs the full read (info + data) for the
            // named variable, driving the cell/struct reference recursion that
            // dereferences cells[i]->internal->id without NULL-checks.
            matvar_t *matvar = Mat_VarRead(mat, name);
            if (matvar != nullptr) {
                Mat_VarFree(matvar);
            }
        }
    }

    Mat_Close(mat);

    return 0;
}