#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

// H3: ReadData route.
// The reference harness drives the generic Mat_VarReadNextInfo /
// Mat_VarReadDataAll path. Here we open the same PoC bytes, enumerate the
// directory, and drive each variable through Mat_VarReadInfo(name) followed by
// Mat_VarRead(mat, name). Mat_VarRead -> ReadData -> Mat_VarRead73 is a
// different public entry point into the crash region than Mat_VarReadDataAll,
// exercising the same unchecked dims-vs-HDF5-size assumption.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Keep the exact byte-to-API mapping of the reference harness: raw bytes
    // -> temp file -> Mat_Open. No prefix consumed, no re-encoding.
    FuzzerTemporaryFile temp_file(data, size);

    mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (matfd == nullptr) {
        return 0;
    }

    // Grab the directory of variable names. Mat_GetDir returns a pointer owned
    // by the mat_t; we must not free it.
    size_t n = 0;
    char **dir = Mat_GetDir(matfd, &n);

    if (dir != nullptr && n > 0) {
        for (size_t i = 0; i < n; i++) {
            const char *name = dir[i];
            if (name == nullptr)
                continue;

            // Read just the metadata/info for this named variable first.
            matvar_t *info = Mat_VarReadInfo(matfd, name);
            if (info != nullptr) {
                Mat_VarFree(info);
            }

            // Now drive the full read through the ReadData dispatcher via the
            // by-name public entry point. This is the H3 route:
            //   Mat_VarRead -> ReadData -> Mat_VarRead73 -> H5Dread.
            matvar_t *matvar = Mat_VarRead(matfd, name);
            if (matvar != nullptr) {
                Mat_VarFree(matvar);
            }
        }
    }

    Mat_Close(matfd);
    return 0;
}