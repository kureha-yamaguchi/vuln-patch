#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include "fuzzer_temp_file.h"
#include "matio_wrap.h"

// Pull in the real public matio API declarations (matvar_t, mat_t, Mat_*).
#include "matio.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Keep the reference harness's byte-to-API mapping EXACTLY: the PoC bytes
    // become the on-disk MAT file verbatim, with no prefix / split / re-encode.
    FuzzerTemporaryFile temp_file(data, size);

    mat_t *mat = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (mat == nullptr) {
        return 0;
    }

    // NEW ROUTE (H5): instead of MatioRead's generic
    //   Mat_VarReadNextInfo -> Mat_VarReadDataAll loop,
    // enumerate the directory and drive each variable through the public
    // read-by-name entry point Mat_VarRead(). For MAT73 this goes
    //   Mat_VarRead -> Mat_VarReadInfo -> ReadData -> Mat_VarRead73
    //       -> Mat_H5ReadNextReferenceData
    // reaching the unchecked cells[i]->internal->id / fields[i]->internal
    // dereference along a path the reference harness never takes.
    //
    // Mat_GetDir is what the reference harness also calls, but we use its
    // returned names to feed Mat_VarRead -- a function no accepted harness
    // calls.

    size_t ndir = 0;
    char **dir = Mat_GetDir(mat, &ndir);

    if (dir != nullptr && ndir > 0) {
        // Use a byte from the fuzz input to pick a starting offset into the
        // directory so mutations explore different variables / orderings,
        // but still iterate all of them.
        size_t start = 0;
        if (size > 0) {
            start = (size_t)data[0] % ndir;
        }

        for (size_t k = 0; k < ndir; k++) {
            size_t i = (start + k) % ndir;
            const char *name = dir[i];
            if (name == nullptr) {
                continue;
            }

            // Read-by-name: drives the MAT73 branch of Mat_VarRead, which
            // forwards to ReadData -> Mat_VarRead73 -> the cell/struct
            // reference-data recursion that holds the unchecked child-pointer
            // assumption.
            matvar_t *matvar = Mat_VarRead(mat, name);

            // matvar is owned by us here (Mat_VarRead returns a fresh var);
            // free it, do not let it leak across inputs.
            if (matvar != nullptr) {
                Mat_VarFree(matvar);
            }
        }
    }

    Mat_Close(mat);
    return 0;
}