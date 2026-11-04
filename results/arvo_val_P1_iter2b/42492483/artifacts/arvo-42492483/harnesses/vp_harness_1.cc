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

// Root cause: Mat_VarRead73() (reached via Mat_VarReadDataAll -> ReadData ->
// Mat_VarRead73 for MAT 7.3 / HDF5 files) trusts the dataset dimensions and
// nbytes it computed from matvar metadata, then hands H5Dread a buffer of
// matvar->nbytes while the underlying HDF5 layout describes a differently sized
// copy. H5D__compact_readvv ends up doing a memcpy whose length comes from the
// HDF5 layout, not from the allocated matio buffer -> heap-buffer-overflow READ.
//
// The reference harness drives the generic Mat_VarReadNextInfo /
// Mat_VarReadDataAll loop. This harness keeps the exact same bytes->file mapping
// (so the recorded PoC stays a valid seed) but drives the parsed state deeper
// and along several routes into Mat_VarRead73:
//   - Mat_VarReadDataAll on the streamed "next info" variable (the anchor path),
//   - Mat_VarReadInfo + Mat_VarReadData by name for every entry in the dir,
//   - Mat_VarRead by name (reads info + data in one shot),
//   - re-entrant reads (read the same variable twice).
// Each of these funnels into ReadData -> Mat_VarRead73 -> H5Dread for 7.3 files.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    FuzzerTemporaryFile temp_file(data, size);

    // Route 1: the anchor path — stream variable infos and read data for each,
    // exactly where the reference harness reaches but with extra re-entrancy.
    {
        mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
        if (matfd != nullptr) {
            matvar_t *matvar = nullptr;
            while ((matvar = Mat_VarReadNextInfo(matfd)) != nullptr) {
                // First full read -> Mat_VarRead73 -> H5Dread.
                Mat_VarReadDataAll(matfd, matvar);
                Mat_VarGetSize(matvar);
                // Re-entrant read on the same parsed state: reaches the data
                // read path again, exercising repeated-use handling.
                Mat_VarReadDataAll(matfd, matvar);
                Mat_VarFree(matvar);
            }
            Mat_Close(matfd);
        }
    }

    // Route 2: directory-driven reads by name. This takes the named-dataset
    // branch (matvar->internal->hdf5_name != NULL => H5Dopen by name) rather
    // than the streamed branch, a distinct way into Mat_VarRead73 / H5Dread.
    {
        mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
        if (matfd != nullptr) {
            size_t n = 0;
            char *const *dir = Mat_GetDir(matfd, &n);
            if (dir != nullptr) {
                for (size_t i = 0; i < n; i++) {
                    if (dir[i] == nullptr)
                        continue;

                    // 2a: read info then data separately.
                    matvar_t *info = Mat_VarReadInfo(matfd, dir[i]);
                    if (info != nullptr) {
                        Mat_VarReadData(matfd, info);
                        Mat_VarGetSize(info);
                        Mat_VarFree(info);
                    }

                    // 2b: single-shot read by name (info + data).
                    matvar_t *full = Mat_VarRead(matfd, dir[i]);
                    if (full != nullptr) {
                        Mat_VarGetSize(full);
                        Mat_VarFree(full);
                    }
                }
            }
            Mat_Close(matfd);
        }
    }

    return 0;
}