#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

// H4: ReadData (caller of Mat_VarRead73).
//
// The reference harness drives the v7.3 variable through
// Mat_VarReadNextInfo + Mat_VarReadDataAll. Here we instead reach
// ReadData via the Mat_VarReadInfo + Mat_VarRead path (name-based open),
// which routes through the same v7.3 handler (Mat_VarRead73) that
// mallocs matvar->data from dims*class-size and hands H5Dread a dataset
// whose on-disk layout may declare a larger extent.
//
// Byte-to-API mapping for the PoC is kept identical to the reference
// harness: (data, size) is written verbatim into a temp file and opened
// with Mat_Open(..., MAT_ACC_RDONLY). We then explore the directory and
// drive each variable through Mat_VarReadInfo-based routes that the
// reference harness does not use.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    FuzzerTemporaryFile temp_file(data, size);

    mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (matfd == nullptr) {
        return 0;
    }

    // Enumerate the directory; this populates internal state that the
    // name-based read path (Mat_VarReadInfo/Mat_VarRead) depends on.
    size_t n = 0;
    char **dir = Mat_GetDir(matfd, &n);

    if (dir != nullptr && n > 0) {
        for (size_t i = 0; i < n; i++) {
            if (dir[i] == nullptr)
                continue;

            // Route-in #1: Mat_VarReadInfo (reads metadata: dims, class,
            // nbytes are established here), then Mat_VarRead which calls
            // ReadData -> Mat_VarRead73. This is a distinct path from the
            // reference harness's Mat_VarReadNextInfo/Mat_VarReadDataAll.
            matvar_t *info = Mat_VarReadInfo(matfd, dir[i]);
            if (info != nullptr) {
                Mat_VarFree(info);
            }

            // Route-in #2: Mat_VarRead does the open-by-name + full read,
            // driving ReadData for the v7.3 handler.
            matvar_t *var = Mat_VarRead(matfd, dir[i]);
            if (var != nullptr) {
                Mat_VarGetSize(var);
                Mat_VarFree(var);
            }
        }
    } else {
        // Fallback: sequential read path (still exercises ReadData via
        // Mat_VarReadNext) in case the directory is unavailable.
        Mat_Rewind(matfd);
        matvar_t *var = nullptr;
        while ((var = Mat_VarReadNext(matfd)) != nullptr) {
            Mat_VarGetSize(var);
            Mat_VarFree(var);
        }
    }

    Mat_Close(matfd);
    return 0;
}