#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

// This harness opens a DIFFERENT route into the Mat_VarRead73 region than the
// accepted harnesses. Instead of walking the file sequentially with
// Mat_VarReadNextInfo / Mat_VarReadNext, it enumerates the variable directory
// with Mat_GetDir and then reads each variable BY NAME through the public
// entry point Mat_VarReadInfo (not called by any accepted harness), followed
// by Mat_VarReadDataAll. The by-name lookup path exercises the directory /
// name-resolution machinery and reaches ReadData -> Mat_VarRead73 -> H5Dread
// via a call sequence the existing set does not use.
//
// The PoC bytes-to-API mapping is preserved exactly: (data,size) are written
// verbatim to a temp file and handed to Mat_Open, just like the reference
// harness.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    FuzzerTemporaryFile temp_file(data, size);

    mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (matfd == nullptr) {
        return 0;
    }

    // Enumerate the variable directory. This returns an array of variable
    // name strings owned by the mat_t.
    size_t n = 0;
    char **dir = Mat_GetDir(matfd, &n);

    if (dir != nullptr && n > 0) {
        // Drive each variable through the BY-NAME read route:
        // Mat_VarReadInfo (public, not used by accepted harnesses) resolves the
        // name via the directory, builds a matvar_t, and reading its data
        // dispatches into ReadData -> Mat_VarRead73.
        for (size_t i = 0; i < n; i++) {
            const char *name = dir[i];
            if (name == nullptr) {
                continue;
            }

            matvar_t *vinfo = Mat_VarReadInfo(matfd, name);
            if (vinfo != nullptr) {
                // Read all data for this variable -> internal ReadData path.
                Mat_VarReadDataAll(matfd, vinfo);
                Mat_VarGetSize(vinfo);
                Mat_VarFree(vinfo);
            }

            // Also take the full by-name read (info + data in one call), which
            // is a distinct public entry point from Mat_VarReadNext used by the
            // accepted set.
            matvar_t *vfull = Mat_VarRead(matfd, name);
            if (vfull != nullptr) {
                Mat_VarGetSize(vfull);
                Mat_VarFree(vfull);
            }
        }
    }

    Mat_Close(matfd);
    return 0;
}