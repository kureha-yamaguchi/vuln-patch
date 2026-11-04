#include <cstddef>
#include <cstdint>
#include <cstdlib>

#include "fuzzer_temp_file.h"
#include "matio_wrap.h"

// Public matio API we drive directly. matio_wrap.h already pulls in matio.h
// (it uses mat_t, matvar_t, Mat_Open, Mat_GetDir, Mat_VarRead... etc.),
// so these declarations resolve against the real library.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Keep the reference harness's exact byte-to-API mapping for the PoC:
    // write (data, size) verbatim to a temp file and open it with Mat_Open.
    FuzzerTemporaryFile temp_file(data, size);

    mat_t *mat = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (mat == nullptr) {
        return 0;
    }

    // NEW ROUTE (H5): enumerate directory names and read each variable BY NAME.
    // This drives ReadData -> Mat_VarRead73 -> Mat_H5ReadNextReferenceData via
    // Mat_VarRead (the read-by-name public entry), which none of the accepted
    // harnesses call. The MAT73 branch of Mat_VarRead resets next_index and
    // calls Mat_VarReadInfo(mat,name) then ReadData(mat,matvar), reaching the
    // same unvalidated child/internal-pointer dereference through a different
    // (named) path than the GetDir/Rewind/ReadNextInfo loop.
    size_t n = 0;
    char **dir = Mat_GetDir(mat, &n);
    if (dir != nullptr && n > 0) {
        for (size_t i = 0; i < n; i++) {
            const char *name = dir[i];
            if (name == nullptr)
                continue;
            // Mat_VarRead reads info + data for the named variable, then
            // returns an owned matvar we must free (library does not own it).
            matvar_t *matvar = Mat_VarRead(mat, name);
            if (matvar != nullptr) {
                // Touch the result through another public accessor to exercise
                // the populated (possibly inconsistent) child state.
                Mat_VarGetSize(matvar);
                Mat_VarFree(matvar);
            }
        }
    }

    // Also drive the generic rewind+next-info sweep so the anchored PoC crash
    // site remains reachable even if Mat_GetDir yields no usable names on this
    // input (preserving the reference mapping's reachability), but AFTER the
    // new named-read route has already executed on the fixed build.
    Mat_Rewind(mat);
    matvar_t *mv = nullptr;
    while ((mv = Mat_VarReadNextInfo(mat)) != nullptr) {
        Mat_VarReadDataAll(mat, mv);
        Mat_VarGetSize(mv);
        Mat_VarFree(mv);
    }

    Mat_Close(mat);
    return 0;
}