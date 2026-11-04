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

// Root cause: Mat_VarRead73 sizes matvar->data via nelems * data_size computed
// from the matvar dimension/class metadata, then hands H5Dread the HDF5
// dataset's own layout. When the HDF5-reported element count disagrees with
// the matio-computed nbytes, H5D__compact_readvv/H5VM_memcpyvv memcpy's past
// the allocation (heap-buffer-overflow READ). The crash is driven purely
// through the public Mat_* read API on an attacker-controlled .mat (v7.3/HDF5)
// file.
//
// This first harness takes the most direct route into the region: open the
// fuzzed bytes as a MAT file, enumerate every variable, and force a full data
// read of each (which dispatches to Mat_VarRead73 -> H5Dread for v7.3 files).
// We diverge from the reference harness by exercising additional read entry
// points (Mat_VarRead by name) and by re-reading, driving the same parsed
// state through more of the H5Dread call path.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    FuzzerTemporaryFile temp_file(data, size);

    mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (matfd == nullptr)
        return 0;

    // Snapshot the directory of variable names. For v7.3 files this walks the
    // HDF5 group structure; the names let us hit the by-name read path too.
    size_t ndir = 0;
    char **dir = Mat_GetDir(matfd, &ndir);
    Mat_Rewind(matfd);

    // Primary route: enumerate variables via info-only reads, then force the
    // full data read. Mat_VarReadDataAll -> ReadData -> Mat_VarRead73 ->
    // H5Dread is the exact call chain in the crash report.
    matvar_t *matvar = nullptr;
    while ((matvar = Mat_VarReadNextInfo(matfd)) != nullptr) {
        // This is the call that drives into the vulnerable region.
        Mat_VarReadDataAll(matfd, matvar);
        Mat_VarGetSize(matvar);
        Mat_VarFree(matvar);
    }

    Mat_Rewind(matfd);

    // Sibling route: read each variable wholesale by name. Mat_VarRead also
    // reaches ReadData -> Mat_VarRead73, but through a different front door
    // (name lookup instead of sequential info walk), potentially exercising
    // struct/cell field recursion differently.
    if (dir != nullptr) {
        for (size_t i = 0; i < ndir; i++) {
            if (dir[i] == nullptr)
                continue;
            matvar_t *v = Mat_VarRead(matfd, dir[i]);
            if (v != nullptr) {
                Mat_VarGetSize(v);
                Mat_VarFree(v);
            }
            Mat_Rewind(matfd);
        }
    }

    // Sibling route: read info-only then explicitly request data, which goes
    // through the same Mat_VarRead73 path for a second time on the same file.
    Mat_Rewind(matfd);
    matvar_t *mv2 = nullptr;
    while ((mv2 = Mat_VarReadNext(matfd)) != nullptr) {
        Mat_VarGetSize(mv2);
        Mat_VarFree(mv2);
    }

    Mat_Close(matfd);

    return 0;
}