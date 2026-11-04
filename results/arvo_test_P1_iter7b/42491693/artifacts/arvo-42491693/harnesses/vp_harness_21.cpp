#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include "fuzzer_temp_file.h"
#include "matio_wrap.h"

// Pull in the real matio public API declarations (matio_wrap.h includes matio.h).
// We call Mat_Open / Mat_GetDir / Mat_VarRead / Mat_VarFree / Mat_Close directly
// to open a NEW ROUTE (the read-by-name path) into Mat_VarRead73 ->
// Mat_H5ReadNextReferenceData that the reference harness does not take.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Keep the reference harness's byte-to-API mapping EXACTLY: the PoC bytes are
    // written verbatim to a temp file and handed to the library's file-opening API.
    FuzzerTemporaryFile temp_file(data, size);
    const char *fname = temp_file.filename();

    // --- NEW ROUTE (H5): read-by-name path via Mat_VarRead ---------------------
    // Mat_VarRead(mat, name) -> Mat_VarReadInfo + ReadData -> Mat_VarRead73 ->
    // Mat_H5ReadNextReferenceData. This is a public entry point that no accepted
    // harness calls; it reaches the faulting child-pointer dereference through
    // Mat_VarReadInfo-produced state rather than the Rewind/ReadNextInfo path.
    {
        mat_t *mat = Mat_Open(fname, MAT_ACC_RDONLY);
        if (mat != nullptr) {
            size_t n = 0;
            char **dir = Mat_GetDir(mat, &n);
            if (dir != nullptr) {
                for (size_t i = 0; i < n; i++) {
                    if (dir[i] == nullptr)
                        continue;
                    // Drive the same parsed state through the read-by-name path.
                    // Mat_VarRead returns a freshly owned variable (or NULL) that
                    // we own and must free; the library keeps ownership of 'mat'
                    // and the 'dir' name array.
                    matvar_t *mv = Mat_VarRead(mat, dir[i]);
                    if (mv != nullptr) {
                        Mat_VarFree(mv);
                    }
                }
            }
            Mat_Close(mat);
        }
    }

    // --- ANCHOR: reproduce the reference harness's exact drive of the PoC ------
    // This preserves the original crash route (Mat_VarReadNextInfo ->
    // Mat_VarReadDataAll -> ReadData -> Mat_VarRead73 -> Mat_H5ReadNextReferenceData)
    // so the recorded PoC still enters the region the same way. On the fixed build
    // (where the crash is gone) the new route above runs fully first.
    return MatioRead(fname);
}