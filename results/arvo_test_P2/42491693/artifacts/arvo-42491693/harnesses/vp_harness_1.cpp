#include <cstddef>
#include <cstdint>
#include <cstdlib>

#include "fuzzer_temp_file.h"
#include "matio_wrap.h"

// First harness: most direct route into the patched region.
//
// The patch sits in Mat_H5ReadGroupInfo, reached while reading MAT 7.3
// (HDF5) struct/cell/reference variables. The crash was in
// Mat_H5ReadNextReferenceData, reached through
//   Mat_VarReadDataAll -> ReadData -> Mat_VarRead73 -> Mat_H5ReadNextReferenceData
// and the reference-info reading path that populates matvar->data with the
// field/cell pointers (Mat_H5ReadGroupInfo) runs during
// Mat_VarReadNextInfo.
//
// The reference harness (MatioRead) already walks every variable with
// Mat_VarReadNextInfo + Mat_VarReadDataAll, which is precisely the chain that
// reaches the touched allocation and the crashing dereference. We keep the
// exact same bytes-to-file mapping so the recorded PoC remains a valid seed,
// then diverge by driving the parsed state through additional passes over the
// same open file: re-reading every variable's data a second time (re-entrant
// use of the same matvar_t info / HDF5 handles) to exercise the group/reference
// reading region along a path the generic single-pass walk does not.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    FuzzerTemporaryFile temp_file(data, size);
    const char *file_name = temp_file.filename();

    mat_t *matfd = Mat_Open(file_name, MAT_ACC_RDONLY);
    if (matfd == nullptr) {
        return 0;
    }

    size_t n = 0;
    Mat_GetDir(matfd, &n);
    Mat_Rewind(matfd);

    matvar_t *matvar = nullptr;
    while ((matvar = Mat_VarReadNextInfo(matfd)) != nullptr) {
        // Primary pass: this is the chain that reaches the patched region
        //   Mat_VarReadDataAll -> ReadData -> Mat_VarRead73
        //     -> Mat_H5ReadNextReferenceData / Mat_H5ReadGroupInfo
        Mat_VarReadDataAll(matfd, matvar);

        // Divergence: drive the same parsed variable through the data-read
        // path a second time. For struct/cell/reference variables this
        // re-enters Mat_VarRead73 / Mat_H5ReadNextReferenceData with the
        // already-populated (and possibly uninitialized-under-malloc) field
        // pointer array, exercising the group/reference region re-entrantly.
        Mat_VarReadDataAll(matfd, matvar);

        Mat_VarGetSize(matvar);
        Mat_VarFree(matvar);
    }

    // Second full sweep over the file to re-open datasets/groups and traverse
    // the reference/group reading region once more from a fresh info pass.
    Mat_Rewind(matfd);
    while ((matvar = Mat_VarReadNextInfo(matfd)) != nullptr) {
        Mat_VarReadDataAll(matfd, matvar);
        Mat_VarGetSize(matvar);
        Mat_VarFree(matvar);
    }

    Mat_Close(matfd);
    return 0;
}