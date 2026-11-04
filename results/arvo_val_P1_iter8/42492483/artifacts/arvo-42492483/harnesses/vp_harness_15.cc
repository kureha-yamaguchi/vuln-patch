#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    // Feed the fuzz bytes to the API exactly as the reference harness does:
    // write them verbatim to a temp file and open with MAT_ACC_RDONLY.
    FuzzerTemporaryFile temp_file(data, size);

    mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (matfd == nullptr)
        return 0;

    // Enumerate the directory of variable names from the (parsed) container.
    // Mat_GetDir returns the list of names; this is the public route that lets
    // us drive Mat_VarRead(mat, name) -> ReadData -> Mat_VarRead73, a path the
    // reference harness (which uses Mat_VarReadNextInfo/Mat_VarReadDataAll)
    // never takes.
    size_t n = 0;
    char **dir = Mat_GetDir(matfd, &n);

    if (dir != nullptr && n > 0) {
        for (size_t i = 0; i < n; i++) {
            if (dir[i] == nullptr)
                continue;

            // Mat_VarReadInfo parses the variable metadata (dims, class_type,
            // data_type, HDF5 layout refs) without the bulk read.
            matvar_t *info = Mat_VarReadInfo(matfd, dir[i]);
            if (info == nullptr)
                continue;
            // The library still owns `info`'s bookkeeping via the directory;
            // free the info-only handle before the full read to avoid driving
            // the half-initialised-teardown path.
            Mat_VarFree(info);

            // Mat_VarRead is the generic dispatcher: it reparses the info and
            // calls ReadData, which for v7.3 files routes into Mat_VarRead73.
            // That is where the dims-derived allocation is handed to H5Dread,
            // the unchecked-size assumption this set probes.
            matvar_t *var = Mat_VarRead(matfd, dir[i]);
            if (var != nullptr) {
                // Exercise size accounting on the fully-read variable; this
                // keeps the completed variable live on the fixed build so the
                // fuzzer can explore further, and does not touch the
                // error-cleanup teardown path that produced the unrelated SEGV.
                Mat_VarGetSize(var);
                Mat_VarFree(var);
            }
        }
    }

    Mat_Close(matfd);
    return 0;
}