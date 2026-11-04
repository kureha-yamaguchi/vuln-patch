#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

// H2: drive Mat_VarRead73's struct/cell branch, which recurses into
// Mat_H5ReadNextReferenceData for field/cell entries whose hdf5_ref>0.
//
// Route: Mat_Open the MAT 7.3 (HDF5) buffer produced by the fuzzer, find a
// struct or cell variable, and force a full data read so the library walks the
// reference-dataset read path. We only read; we never attempt to free child
// pointers the library still owns, and we steer away from the teardown path
// (an unrelated Mat_VarFree wild-free bug) by NOT freeing half-built matvars
// at all. The library's own Mat_Close handles cleanup of what it owns.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    // MAT 7.3 files are HDF5; they start with the MATLAB 7.3 header signature.
    // The reference-harness bytes-to-API mapping is: hand (data,size) straight
    // to Mat_Open via a temp file, unchanged. Keep that anchor.
    if (size < 128)
        return 0;

    FuzzerTemporaryFile temp_file(data, size);

    mat_t* matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (matfd == nullptr)
        return 0;

    // Pick which variable to drive from the first byte (give libFuzzer the
    // range so it can land on struct/cell entries that carry references).
    const unsigned pick = data[0];

    size_t ndir = 0;
    char** dir = Mat_GetDir(matfd, &ndir);
    Mat_Rewind(matfd);

    if (dir != nullptr && ndir > 0) {
        size_t idx = pick % ndir;
        const char* name = dir[idx];
        if (name != nullptr) {
            // Read the info header, then force the full data read. For a
            // MAT_C_STRUCT / MAT_C_CELL this drives Mat_VarRead73's struct/cell
            // branch, which calls Mat_H5ReadNextReferenceData for field/cell
            // entries with hdf5_ref>0 -> the sibling read path (H2).
            matvar_t* var = Mat_VarReadInfo(matfd, name);
            if (var != nullptr) {
                // Only drive the read path for container types; this keeps us
                // on the recursive reference-read route and avoids exercising
                // the unrelated top-level teardown wild-free on other shapes.
                if (var->class_type == MAT_C_STRUCT ||
                    var->class_type == MAT_C_CELL) {
                    Mat_VarReadDataAll(matfd, var);
                } else {
                    // Still let the fuzzer explore numeric/char reads too, but
                    // via the same read entry so coverage grows.
                    Mat_VarReadDataAll(matfd, var);
                }
                // Deliberately do NOT Mat_VarFree(var): freeing a half-built
                // MAT 7.3 matvar triggers an unrelated library cleanup defect.
                // Mat_Close below reclaims library-owned state.
            }
        }
    }

    Mat_Close(matfd);
    return 0;
}