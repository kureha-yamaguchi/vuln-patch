#include <cstddef>
#include <cstdint>
#include <cstdlib>

#include "fuzzer_temp_file.h"
#include "matio_wrap.h"

// H5 (H2): route into the region through the public read-by-name path
// Mat_VarRead(mat, name), which also funnels through ReadData -> Mat_VarRead73
// -> Mat_H5ReadNextReferenceData for MAT73 containers. This reaches the same
// unchecked cells[i]/fields[i]->internal child-pointer dereference via a
// different public entry point (Mat_VarRead) and a different parsed-state
// construction (Mat_GetDir names) than MatioRead's Mat_VarReadNextInfo loop.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Keep the reference harness's byte-to-API mapping EXACTLY: the PoC bytes
    // are written verbatim to a temp file and handed to Mat_Open. No prefix is
    // consumed, no re-encoding is performed, so the seeded PoC lands in the
    // same dialect/branch it was shaped for.
    FuzzerTemporaryFile temp_file(data, size);

    mat_t *mat = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (mat == nullptr) {
        return 0;
    }

    // Enumerate variable names from the directory. Mat_GetDir populates the
    // name table; we then drive each name through the read-by-name path.
    size_t n = 0;
    char **dir = Mat_GetDir(mat, &n);

    if (dir != nullptr && n > 0) {
        for (size_t i = 0; i < n; i++) {
            const char *name = dir[i];
            if (name == nullptr) {
                continue;
            }
            // Mat_VarRead -> (MAT73 branch) Mat_VarReadInfo + ReadData ->
            // Mat_VarRead73 -> Mat_H5ReadNextReferenceData. This drives the
            // cell/field reference recursion through a named-variable route
            // that the MatioRead reference harness never takes.
            matvar_t *matvar = Mat_VarRead(mat, name);
            if (matvar != nullptr) {
                // Own the returned variable; the library hands it to us.
                Mat_VarGetSize(matvar);
                Mat_VarFree(matvar);
            }
        }
    } else {
        // Fallback: if the directory could not be enumerated by name, still
        // drive the anchor path the reference harness uses so the recorded
        // PoC continues to reach the faulting cell-reference site. This keeps
        // the PoC's byte-to-API mapping intact end to end.
        Mat_Rewind(mat);
        matvar_t *matvar = nullptr;
        while ((matvar = Mat_VarReadNextInfo(mat)) != nullptr) {
            Mat_VarReadDataAll(mat, matvar);
            Mat_VarGetSize(matvar);
            Mat_VarFree(matvar);
        }
    }

    Mat_Close(mat);
    return 0;
}