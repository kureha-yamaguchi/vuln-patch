#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

// H2: Mat_VarRead73 numeric branch.
//
// The reference harness drives bytes->file via FuzzerTemporaryFile and then
// calls Mat_Open / Mat_VarReadNextInfo / Mat_VarReadDataAll, exactly the path
// that reaches ReadData -> Mat_VarRead73 -> H5Dread for an HDF5 (v7.3) MAT
// file. The recorded PoC is a valid v7.3 container; mutations of it steer the
// contained HDF5 datasets' class/layout metadata.
//
// We keep that same bytes-to-API mapping (the whole buffer is the MAT file, no
// re-encoding, so the PoC stays a valid seed) and then diverge:
//   - we explicitly iterate every variable and force the numeric read branch
//     of Mat_VarRead73 by calling Mat_VarRead on each entry by name as well as
//     via Mat_VarReadDataAll, so numeric classes other than the PoC's own
//     (MAT_C_SINGLE / MAT_C_INT32 / ... any MAT_C_DOUBLE..MAT_C_UINT8) are all
//     exercised through the oversized-layout-vs-malloc(nbytes) mismatch.
//   - we read both by Info+DataAll and by name, so the index-open route
//     (Mat_VarRead) and the sequential route (Mat_VarReadNextInfo) both reach
//     Mat_VarRead73's numeric branch.
//
// The controlling fields (dataset layout size vs dims*class-size) live inside
// the HDF5 bytes of the input and are left entirely to the fuzzer's mutation of
// the container; we do not clamp them.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Minimal container needs at least a MAT header (128 bytes) to be worth
    // opening as v7.3; bail early otherwise to keep executions fast.
    if (size < 128)
        return 0;

    // Same bytes-to-API mapping as the reference harness: the whole buffer is
    // the MAT file, written verbatim to a temp file and opened.
    FuzzerTemporaryFile temp_file(data, size);

    mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (matfd == nullptr)
        return 0;

    // Route A: name-driven open. Mat_GetDir enumerates variable names; reading
    // each by name goes through the index-open path into ReadData ->
    // Mat_VarRead73 numeric branch.
    size_t ndir = 0;
    char **dir = Mat_GetDir(matfd, &ndir);
    if (dir != nullptr) {
        for (size_t i = 0; i < ndir; i++) {
            if (dir[i] == nullptr)
                continue;
            // Mat_VarRead reads info + data for the named variable, driving the
            // numeric class branch (MAT_C_DOUBLE..MAT_C_UINT8) with its
            // malloc(nbytes) destination vs the dataset's on-disk layout size.
            matvar_t *mv = Mat_VarRead(matfd, dir[i]);
            if (mv != nullptr) {
                Mat_VarGetSize(mv);
                Mat_VarFree(mv);
            }
        }
    }

    // Route B: sequential info-then-data (the reference path), which exercises
    // the same numeric branch via Mat_VarReadDataAll but through the
    // next-info iterator rather than the name index.
    Mat_Rewind(matfd);
    matvar_t *matvar = nullptr;
    while ((matvar = Mat_VarReadNextInfo(matfd)) != nullptr) {
        // Force the data read regardless of class so numeric variables hit the
        // Mat_VarRead73 numeric branch and H5Dread.
        Mat_VarReadDataAll(matfd, matvar);
        Mat_VarGetSize(matvar);
        Mat_VarFree(matvar);
    }

    Mat_Close(matfd);
    return 0;
}