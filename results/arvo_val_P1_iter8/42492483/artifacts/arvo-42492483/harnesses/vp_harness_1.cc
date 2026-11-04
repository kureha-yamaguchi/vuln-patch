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

// H2: Mat_H5ReadNextReferenceData.
//
// The PoC is a MAT 7.3 (HDF5) container. Mat_VarRead73 dispatches
// MAT_C_STRUCT / MAT_C_CELL fields that are datasets of HDF5 object
// references into Mat_H5ReadNextReferenceData, which sizes matvar->data
// from the field's dims (SafeMulDims / nbytes) and then issues the same
// H5Dread into that buffer. If the referenced dataset's on-disk HDF5
// layout describes more bytes than the dims-derived allocation, the copy
// overruns in the same H5Dread / H5VM_memcpyvv path.
//
// To reach that site we must:
//   - keep the exact bytes-to-API mapping of the reference harness so the
//     recorded PoC remains a valid seed (raw (data,size) -> temp file ->
//     Mat_Open), and
//   - drive the parsed variables all the way to data-read, recursively,
//     so struct/cell fields get expanded and reference datasets are
//     dereferenced and read.
//
// Mat_VarReadDataAll recursively reads struct/cell members (which lands in
// Mat_VarRead73's STRUCT/CELL branches and thus Mat_H5ReadNextReferenceData),
// so that is the direct public route into the assigned region. We also
// exercise Mat_VarRead (the generic dispatcher that routes through ReadData)
// and a second read to probe re-entrant / repeated use of the same parsed
// state.

static void drive_variable(mat_t *matfd, matvar_t *matvar) {
    if (matvar == nullptr)
        return;

    // Primary route: read ALL data recursively. For MAT 7.3 struct/cell
    // variables this descends into fields and, for fields that are datasets
    // of H5R_OBJECT references, into Mat_H5ReadNextReferenceData -> H5Dread.
    Mat_VarReadDataAll(matfd, matvar);

    // Touch the sized metadata the overflow is computed from.
    Mat_VarGetSize(matvar);

    // Re-entrant probe: read the same (already-expanded) variable's data
    // again through the generic path. This exercises the dims-vs-HDF5-size
    // assumption a second time on state the library already owns.
    Mat_VarReadDataAll(matfd, matvar);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Keep the reference harness's bytes-to-API mapping verbatim: the raw
    // fuzz bytes become the MAT file. This keeps the recorded PoC a valid
    // seed and lets the fuzzer mutate the embedded HDF5 container (the
    // /#refs# group, referenced-dataset dims and layout nbytes) freely.
    FuzzerTemporaryFile temp_file(data, size);

    mat_t *matfd = nullptr;
    try {
        matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    } catch (...) {
        return 0;
    }
    if (matfd == nullptr)
        return 0;

    try {
        size_t n = 0;
        Mat_GetDir(matfd, &n);
        Mat_Rewind(matfd);

        // Route A: iterate variables via the info/read-all path. This drives
        // Mat_VarRead73 and, for struct/cell-of-references fields, reaches
        // Mat_H5ReadNextReferenceData.
        matvar_t *matvar = nullptr;
        while ((matvar = Mat_VarReadNextInfo(matfd)) != nullptr) {
            drive_variable(matfd, matvar);
            Mat_VarFree(matvar);
        }

        // Route B: generic dispatcher entry point (Mat_VarRead -> ReadData ->
        // Mat_VarRead73). Walk the directory by name so we re-enter the
        // region through a different public call than Mat_VarReadNextInfo.
        Mat_Rewind(matfd);
        char **dir = Mat_GetDir(matfd, &n);
        if (dir != nullptr) {
            for (size_t i = 0; i < n; i++) {
                if (dir[i] == nullptr)
                    continue;
                matvar_t *mv = Mat_VarRead(matfd, dir[i]);
                if (mv != nullptr) {
                    Mat_VarGetSize(mv);
                    Mat_VarFree(mv);
                }
            }
        }
    } catch (...) {
        try {
            Mat_Close(matfd);
        } catch (...) {
        }
        return 0;
    }

    try {
        Mat_Close(matfd);
    } catch (...) {
    }
    return 0;
}