#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

// H3: drive the PoC bytes into ReadData -> Mat_VarRead73 through the
// Mat_VarReadInfo / Mat_VarRead public entry point (a different route than
// the reference harness's Mat_VarReadNextInfo + Mat_VarReadDataAll).
//
// Feed the raw bytes to Mat_Open exactly as the reference harness does (via a
// temporary file, no prefix consumed, no re-encoding). Then, instead of the
// generic Next/ReadDataAll loop, obtain variable names from the directory and
// drive each one through Mat_VarRead(), which internally calls the static
// ReadData() dispatcher -> Mat_VarRead73(). This exercises the same unchecked
// dims-vs-HDF5-size assumption via a route no accepted harness takes.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    FuzzerTemporaryFile temp_file(data, size);

    mat_t* matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (matfd == nullptr) {
        return 0;
    }

    // Enumerate variable names from the directory. Mat_GetDir returns a
    // library-owned array of name strings; do not free it.
    size_t n = 0;
    char** dir = Mat_GetDir(matfd, &n);

    if (dir != nullptr && n > 0) {
        for (size_t i = 0; i < n; i++) {
            if (dir[i] == nullptr)
                continue;

            // Route in through the public read-by-name path:
            // Mat_VarRead -> ReadData (static) -> Mat_VarRead73.
            // Mat_VarRead reads info then data for the named variable.
            matvar_t* matvar = Mat_VarRead(matfd, dir[i]);

            // On the fixed build (no crash in Mat_VarRead73), continue
            // exploring: inspect but do not re-drive teardown-heavy paths.
            if (matvar != nullptr) {
                Mat_VarFree(matvar);
            }
        }
    }

    Mat_Close(matfd);
    return 0;
}