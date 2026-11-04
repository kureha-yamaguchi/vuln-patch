// Copyright 2019 Google Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

// Root-cause probe for the HDF5/MAT 7.3 read path:
//
//   Mat_VarRead73 -> H5Dread -> ... -> H5VM_memcpyvv -> memcpy heap-overflow
//
// The crash stems from a mismatch between the number of bytes matio
// allocates for matvar->data (computed from the matvar dims via
// SafeMulDims/SafeMul and the class/data_type size) and the amount of
// data HDF5 actually copies out of the dataset (driven by the layout
// stored in the file, H5O_layout_copy). When those disagree, the
// memcpy in H5VM_memcpyvv reads/writes past the allocation.
//
// The public reference harness only ever calls Mat_VarReadDataAll once.
// The read path into Mat_VarRead73 is reachable through:
//   Mat_VarReadDataAll -> ReadData -> Mat_VarRead73
// and through the sibling reference-chasing path
//   Mat_VarReadNext/Mat_VarRead -> ... -> Mat_H5ReadNextReferenceData
//                                      -> Mat_VarRead73 (recursive).
//
// This harness anchors on the exact byte mapping of the reference target
// (raw (data,size) -> temp file -> Mat_Open) so the recorded PoC remains a
// valid seed, then diverges by exercising several distinct entry points
// that all funnel into the same HDF5 read region, including repeated and
// re-entrant reads of the same variable, and the by-name / by-index
// reader variants that the generic harness never touches.

static void exercise_variable(mat_t *mat, matvar_t *matvar) {
    if (matvar == nullptr)
        return;

    // Path 1: full data read (drives ReadData -> Mat_VarRead73 -> H5Dread).
    Mat_VarReadDataAll(mat, matvar);

    // Path 2: size accounting over the (possibly) just-read variable.
    Mat_VarGetSize(matvar);

    // Path 3: re-read the same variable a second time. This re-enters the
    // read region with state already populated, exercising the allocate/
    // copy logic again against the same file-derived layout.
    Mat_VarReadDataAll(mat, matvar);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // 1) Carve input: keep the reference harness's exact mapping so the
    //    recorded PoC stays a valid seed (raw bytes -> temp file).
    FuzzerTemporaryFile temp_file(data, size);

    mat_t *mat = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (mat == nullptr)
        return 0;

    // Populate the directory (also validates the file's variable table).
    size_t n = 0;
    char **dir = Mat_GetDir(mat, &n);

    // Entry point A: iterate the whole directory via the "info then data"
    // streaming API, exactly as the reference harness discovers variables,
    // but drive each one deeper (repeated reads, size queries).
    Mat_Rewind(mat);
    matvar_t *matvar = nullptr;
    while ((matvar = Mat_VarReadNextInfo(mat)) != nullptr) {
        exercise_variable(mat, matvar);
        Mat_VarFree(matvar);
    }

    // Entry point B: read variables by name. Mat_VarRead reads info AND data
    // in one shot, taking a path into ReadData -> Mat_VarRead73 that the
    // streaming "ReadNextInfo + ReadDataAll" split does not, and which also
    // handles struct/cell fields recursively (the recursive Mat_VarRead73
    // branch in the crash function).
    if (dir != nullptr) {
        for (size_t i = 0; i < n; i++) {
            if (dir[i] == nullptr)
                continue;
            matvar_t *byname = Mat_VarRead(mat, dir[i]);
            if (byname != nullptr) {
                Mat_VarGetSize(byname);
                // Re-read by name to re-enter the HDF5 read region with a
                // freshly materialised matvar_t.
                Mat_VarReadDataAll(mat, byname);
                Mat_VarFree(byname);
            }

            // Also probe the info-only reader by name, then pull data.
            Mat_Rewind(mat);
            matvar_t *info = Mat_VarReadInfo(mat, dir[i]);
            if (info != nullptr) {
                exercise_variable(mat, info);
                Mat_VarFree(info);
            }
        }
    }

    // Entry point C: streaming full reads via Mat_VarReadNext, which merges
    // info+data acquisition and recurses through struct/cell members into
    // Mat_VarRead73 once more.
    Mat_Rewind(mat);
    while ((matvar = Mat_VarReadNext(mat)) != nullptr) {
        Mat_VarGetSize(matvar);
        Mat_VarReadDataAll(mat, matvar);
        Mat_VarFree(matvar);
    }

    Mat_Close(mat);
    return 0;
}