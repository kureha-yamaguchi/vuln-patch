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

// Sibling-bug harness for the HDF5/MAT 7.3 read path.
//
// ROOT CAUSE (from the crash report): Mat_VarRead73() computes matvar->nbytes
// from the MAT variable's own dims/class and allocates a buffer of that size,
// then hands H5Dread the dataset. Inside HDF5 the layout/extent recorded in the
// file (H5O_layout_copy allocation) governs the memcpy length in
// H5D__compact_readvv / H5VM_memcpyvv. When the file's stored layout is
// inconsistent with the matio-computed buffer size, the memcpy reads past the
// allocated buffer -> heap-buffer-overflow. Nothing in Mat_VarRead73 validates
// the HDF5-side extent against its own nbytes computation.
//
// A sibling is ANY other way of driving a matvar through this read path such
// that the file-recorded extent and the matio-computed nbytes disagree. The
// reference harness only ever calls Mat_VarReadDataAll once per variable in a
// single forward sweep. Here we:
//   - keep the exact bytes->temp-file->Mat_Open mapping (so the PoC is a valid
//     seed),
//   - drive EACH variable through the read path via several sibling entry
//     points (Mat_VarRead by name, Mat_VarReadInfo + Mat_VarReadDataAll,
//     Mat_VarReadNextInfo + Mat_VarReadDataAll),
//   - exercise re-entrant / repeated reads of the same variable,
//   - recurse into struct/cell fields via Mat_VarGetStructFieldByIndex and
//     Mat_VarGetCell, which drive Mat_VarRead73 on nested variables through
//     Mat_H5ReadNextReferenceData / recursive Mat_VarRead73.
//
// All of these ultimately funnel into Mat_VarRead73 -> H5Dread -> the memcpy
// frame, along paths the generic reference harness does not take.

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

// Forward decl so we can recurse into container variables.
static void ExerciseVar(mat_t *mat, matvar_t *matvar, int depth);

// Walk nested fields/cells and force their data reads too. This drives
// Mat_VarRead73 on child variables through the recursive / reference paths
// (Mat_H5ReadNextReferenceData and recursive Mat_VarRead73) that the reference
// harness never touches explicitly.
static void ExerciseContainer(mat_t *mat, matvar_t *matvar, int depth)
{
    if (matvar == nullptr || depth > 6)
        return;

    switch (matvar->class_type) {
        case MAT_C_STRUCT: {
            unsigned nfields = Mat_VarGetNumberOfFields(matvar);
            size_t nelems = 1;
            for (int d = 0; d < matvar->rank; ++d) {
                if (matvar->dims != nullptr)
                    nelems *= matvar->dims[d];
            }
            if (nfields == 0 || nelems == 0)
                break;
            // Cap to avoid pathological blow-up while still probing siblings.
            if (nelems > 256) nelems = 256;
            for (size_t i = 0; i < nelems; ++i) {
                for (unsigned f = 0; f < nfields; ++f) {
                    matvar_t *field =
                        Mat_VarGetStructFieldByIndex(matvar, f, i);
                    ExerciseVar(mat, field, depth + 1);
                }
            }
            break;
        }
        case MAT_C_CELL: {
            int ncells = Mat_VarGetNumberOfFields(matvar); // not meaningful; use dims
            (void)ncells;
            size_t nelems = 1;
            for (int d = 0; d < matvar->rank; ++d) {
                if (matvar->dims != nullptr)
                    nelems *= matvar->dims[d];
            }
            if (nelems == 0)
                break;
            if (nelems > 256) nelems = 256;
            for (size_t i = 0; i < nelems; ++i) {
                matvar_t *cell = Mat_VarGetCell(matvar, (int)i);
                ExerciseVar(mat, cell, depth + 1);
            }
            break;
        }
        default:
            break;
    }
}

static void ExerciseVar(mat_t *mat, matvar_t *matvar, int depth)
{
    if (matvar == nullptr || depth > 6)
        return;

    // Force the data read: this is the path that reaches Mat_VarRead73 ->
    // H5Dread -> H5D__contig_read -> ... -> H5VM_memcpyvv -> memcpy.
    Mat_VarReadDataAll(mat, matvar);

    // Size computation path (SafeMulDims / SafeMul) exercised again.
    Mat_VarGetSize(matvar);

    // Recurse into any nested container to drive child reads.
    ExerciseContainer(mat, matvar, depth);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // Same bytes->file->Mat_Open mapping as the reference harness, so the
    // recorded PoC remains a valid seed.
    FuzzerTemporaryFile temp_file(data, size);

    mat_t *mat = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (mat == nullptr)
        return 0;

    // --- Pass 1: generic forward sweep via Mat_VarReadNextInfo, but drive the
    //     data read + recurse into containers (deeper than the reference). ---
    {
        Mat_Rewind(mat);
        matvar_t *matvar = nullptr;
        int count = 0;
        while ((matvar = Mat_VarReadNextInfo(mat)) != nullptr && count < 4096) {
            ExerciseVar(mat, matvar, 0);
            Mat_VarFree(matvar);
            ++count;
        }
    }

    // --- Pass 2: directory-driven access by name. This uses Mat_VarRead /
    //     Mat_VarReadInfo, sibling entry points into the same Mat_VarRead73
    //     read path, selecting variables by their stored names rather than by
    //     sequential info reads. Disagreements between stored HDF5 extent and
    //     matio nbytes surface here too. ---
    {
        size_t n = 0;
        char **dir = Mat_GetDir(mat, &n);
        if (dir != nullptr) {
            for (size_t i = 0; i < n && i < 4096; ++i) {
                if (dir[i] == nullptr)
                    continue;

                // Info-only read, then explicit data-all read.
                matvar_t *info = Mat_VarReadInfo(mat, dir[i]);
                if (info != nullptr) {
                    ExerciseVar(mat, info, 0);
                    Mat_VarFree(info);
                }

                // Full read in one shot (Mat_VarRead -> ReadData ->
                // Mat_VarRead73). Independent allocation path.
                Mat_Rewind(mat);
                matvar_t *full = Mat_VarRead(mat, dir[i]);
                if (full != nullptr) {
                    // Re-entrant: ask for the data again on the already-read
                    // variable to probe repeated-read handling.
                    Mat_VarReadDataAll(mat, full);
                    Mat_VarGetSize(full);
                    ExerciseContainer(mat, full, 0);
                    Mat_VarFree(full);
                }
            }
        }
    }

    Mat_Close(mat);
    return 0;
}