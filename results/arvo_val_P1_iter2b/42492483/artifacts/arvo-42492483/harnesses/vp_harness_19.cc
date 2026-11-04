#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

// Sibling-bug harness for the H5Dread/memcpy heap-buffer-overflow reached via
// Mat_VarRead73.  The root cause: matvar->nbytes (buffer allocated from the
// MATLAB-side dimensions/class) can disagree with the amount HDF5 copies out of
// the dataset layout.  The accepted harnesses walk the top-level variable list
// and call Mat_VarReadDataAll / Mat_VarRead.  This harness instead drives the
// SAME parsed state through:
//   * Mat_VarReadInfo(mat, name)       -- name-based lookup entry point
//   * Mat_VarGetStructFieldByIndex /
//     Mat_VarGetStructs                -- struct-field navigation, which forces
//                                         the MAT_C_STRUCT branch of
//                                         Mat_VarRead73 and the reference-data
//                                         path (Mat_H5ReadNextReferenceData),
//                                         an uncovered route into the region.
//   * Mat_VarReadDataLinear(... start,stride,edge ...) -- a different public
//                                         read entry point with its own
//                                         nelems/edge arithmetic feeding the
//                                         same H5Dread/memcpy site.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    FuzzerTemporaryFile temp_file(data, size);

    mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (matfd == nullptr) {
        return 0;
    }

    // Enumerate the directory so we can drive the name-based lookup path.
    size_t ndir = 0;
    char **dir = Mat_GetDir(matfd, &ndir);

    if (dir != nullptr && ndir > 0) {
        for (size_t d = 0; d < ndir; d++) {
            if (dir[d] == nullptr)
                continue;

            // Name-based info read -- a public entry point not used by the
            // accepted harnesses.
            Mat_Rewind(matfd);
            matvar_t *info = Mat_VarReadInfo(matfd, dir[d]);
            if (info == nullptr)
                continue;

            // If this is a struct, navigate its fields.  Reading struct fields
            // forces the MAT_C_STRUCT branch of Mat_VarRead73 and, for fields
            // that are reference datasets, Mat_H5ReadNextReferenceData -- an
            // uncovered route into the vulnerable region.
            if (info->class_type == MAT_C_STRUCT) {
                char *const *fieldnames = Mat_VarGetStructFieldnames(info);
                int nfields = Mat_VarGetNumberOfFields(info);
                for (int f = 0; f < nfields; f++) {
                    // By-index field access.
                    matvar_t *fld =
                        Mat_VarGetStructFieldByIndex(info, (size_t)f, 0);
                    (void)fld;
                    // By-name field access drives a different lookup path.
                    if (fieldnames != nullptr && fieldnames[f] != nullptr) {
                        matvar_t *fld2 = Mat_VarGetStructFieldByName(
                            info, fieldnames[f], 0);
                        (void)fld2;
                    }
                }
            }

            // Drive the full data read (this is where Mat_VarRead73 pulls
            // the data for every class via H5Dread).
            Mat_VarReadDataAll(matfd, info);

            // Linear partial read -- a distinct public read entry point with
            // its own start/stride/edge arithmetic feeding the same read site.
            if (info->rank > 0 && info->dims != nullptr) {
                int rank = info->rank;
                std::vector<int> start(rank, 0);
                std::vector<int> stride(rank, 1);
                std::vector<int> edge(rank, 1);
                for (int r = 0; r < rank; r++) {
                    // Request at least one element along each dimension, clamped
                    // to the reported extent so the library accepts the request.
                    size_t dimr = info->dims[r];
                    edge[r] = (dimr > 0) ? 1 : 0;
                }
                Mat_VarReadDataLinear(matfd, info, start.data(), stride.data(),
                                      edge.data());
            }

            Mat_VarGetSize(info);
            Mat_VarFree(info);
        }

        // Free directory copy if the library handed us one we own.
        // (Mat_GetDir returns an internal pointer; do not free it.)
    }

    // Also exercise the sequential reader by name-less iteration so mutated
    // inputs that lack a parseable directory still reach the region.
    Mat_Rewind(matfd);
    matvar_t *matvar = nullptr;
    while ((matvar = Mat_VarReadNextInfo(matfd)) != nullptr) {
        if (matvar->class_type == MAT_C_STRUCT) {
            int nfields = Mat_VarGetNumberOfFields(matvar);
            for (int f = 0; f < nfields; f++) {
                matvar_t *fld =
                    Mat_VarGetStructFieldByIndex(matvar, (size_t)f, 0);
                (void)fld;
            }
        }
        Mat_VarReadDataAll(matfd, matvar);
        Mat_VarGetSize(matvar);
        Mat_VarFree(matvar);
    }

    Mat_Close(matfd);
    return 0;
}