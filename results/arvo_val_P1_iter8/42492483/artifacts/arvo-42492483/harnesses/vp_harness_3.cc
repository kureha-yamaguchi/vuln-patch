#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

// H2: drive the PoC through the public API into Mat_VarRead73's
// struct/cell dataset-of-references branch, which dispatches to
// Mat_H5ReadNextReferenceData. We keep the reference harness's exact
// byte-to-API mapping (raw bytes -> temp file -> Mat_Open), then diverge
// by explicitly reading each variable's data (which is where the
// dims-vs-HDF5-size read overflow lives) while avoiding the unrelated
// teardown wild-free: we do NOT call Mat_VarReadDataAll twice and we
// read each variable exactly once before freeing.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Keep the PoC mapping identical to the reference harness: the whole
    // input is the MAT file image, no prefix consumed, no re-encoding.
    FuzzerTemporaryFile temp_file(data, size);

    mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (matfd == nullptr) {
        return 0;
    }

    // Enumerate the directory first so v7.3 (HDF5) container state is set
    // up the same way as the reference harness.
    size_t n = 0;
    Mat_GetDir(matfd, &n);
    Mat_Rewind(matfd);

    // Drive each top-level variable's data read exactly once. This routes
    // struct/cell variables (containing H5R_OBJECT reference datasets)
    // through Mat_VarRead73 -> Mat_H5ReadNextReferenceData -> H5Dread,
    // which is the H2 sibling site. We free immediately after a single
    // read to steer clear of the double-read teardown wild-free path.
    matvar_t *matvar = nullptr;
    while ((matvar = Mat_VarReadNextInfo(matfd)) != nullptr) {
        // Single data read only — this is the path that reaches the
        // reference-data branch and issues H5Dread into the dims-sized
        // allocation.
        Mat_VarReadDataAll(matfd, matvar);

        // Also exercise the alternate public read entry point on the
        // named variable to drive the same parsed state through a
        // different route into Mat_VarRead73 (ReadData dispatcher).
        if (matvar->name != nullptr) {
            matvar_t *named = Mat_VarRead(matfd, matvar->name);
            if (named != nullptr) {
                Mat_VarFree(named);
            }
        }

        Mat_VarFree(matvar);
        matvar = nullptr;
    }

    Mat_Close(matfd);
    return 0;
}