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

// Root cause (from the crash report):
//   Mat_VarRead73 computes matvar->nbytes from the MAT-file header dimensions
//   / class size (SafeMulDims + SafeMul), allocates malloc(nbytes), and hands
//   that buffer to HDF5 (H5Dread). HDF5 computes the element count independently
//   from the dataset's own on-disk layout (H5O_layout_copy sized the backing
//   store). When the two disagree — matio's declared nbytes is SMALLER than what
//   HDF5 believes the dataset holds — HDF5's gather/compact-read memcpy's more
//   bytes than matio allocated: heap-buffer-overflow READ at the memcpy frame.
//
// This harness drives the SAME route-in (ReadData -> Mat_VarRead73 via
// Mat_VarReadData / Mat_VarReadDataAll) but EXPLORES other entry paths into the
// read machinery before anchoring:
//   * Mat_VarReadInfo + per-cell / per-field Mat_VarReadData (exercises the
//     struct / cell recursion paths into Mat_VarRead73 and
//     Mat_H5ReadNextReferenceData, which the generic reference harness mixes
//     differently).
//   * A metamorphic / consistency oracle: before reading data, record the
//     declared element geometry (rank * dims); after reading, verify the
//     reported data_size * nelems is internally consistent with nbytes. A
//     correct implementation must satisfy nbytes == data_size * prod(dims)
//     (modulo complex doubling) whenever the read succeeded without overflow.
//     A silent fix that clamps nbytes but leaves dims untouched would violate
//     this and be caught here even if ASan no longer fires.

static size_t prod_dims(const matvar_t *v) {
    if (v == nullptr || v->dims == nullptr || v->rank <= 0)
        return 0;
    size_t n = 1;
    for (int i = 0; i < v->rank; i++) {
        size_t d = (size_t)v->dims[i];
        if (d == 0) { n = 0; break; }
        // saturating-ish multiply to avoid our own UB in the oracle
        if (d != 0 && n > (size_t)-1 / d) return (size_t)-1;
        n *= d;
    }
    return n;
}

// Consistency oracle: for a numeric/char variable that was read successfully,
// nbytes must equal data_size * element_count (x2 for complex split storage is
// handled by the library by allocating two halves, so nbytes still == count*sz).
static void check_consistency(const matvar_t *v) {
    if (v == nullptr || v->data == nullptr)
        return;
    switch (v->class_type) {
        case MAT_C_DOUBLE:
        case MAT_C_SINGLE:
        case MAT_C_INT64:
        case MAT_C_UINT64:
        case MAT_C_INT32:
        case MAT_C_UINT32:
        case MAT_C_INT16:
        case MAT_C_UINT16:
        case MAT_C_INT8:
        case MAT_C_UINT8:
        case MAT_C_CHAR:
            break;
        default:
            return;  // containers: nbytes semantics differ, skip
    }
    size_t count = prod_dims(v);
    if (count == 0 || count == (size_t)-1)
        return;  // couldn't compute cleanly; don't risk a false positive
    size_t ds = v->data_size;
    if (ds == 0)
        return;
    // Overflow-safe expected size.
    if (count > (size_t)-1 / ds)
        return;  // declared size overflows size_t; the library should have
                 // rejected this, not our concern for the equality oracle
    size_t expected = count * ds;
    if (v->nbytes != expected) {
        fprintf(stderr,
                "[oracle:nbytes-geometry] class=%d nbytes=%zu expected=%zu "
                "(count=%zu data_size=%zu) disagree\n",
                (int)v->class_type, (size_t)v->nbytes, expected, count, ds);
        std::abort();
    }
}

static void explore_variable(mat_t *mat, matvar_t *matvar) {
    if (matvar == nullptr)
        return;

    // Touch metadata before any data read (cheap, no allocation).
    Mat_VarGetSize(matvar);

    // For containers, recurse into children's *info* first so the struct/cell
    // routes into Mat_VarRead73 / Mat_H5ReadNextReferenceData get exercised.
    if (matvar->class_type == MAT_C_STRUCT || matvar->class_type == MAT_C_CELL) {
        // Reading data on a container drives the recursion through
        // Mat_VarRead73's STRUCT/CELL cases into the numeric leaves.
        Mat_VarReadDataAll(mat, matvar);
        // Walk resulting field/cell children and apply the oracle to leaves.
        if (matvar->data != nullptr && matvar->class_type == MAT_C_CELL) {
            size_t n = prod_dims(matvar);
            if (n != (size_t)-1 && n > 0) {
                matvar_t **cells = (matvar_t **)matvar->data;
                for (size_t i = 0; i < n; i++) {
                    if (cells[i] != nullptr)
                        check_consistency(cells[i]);
                }
            }
        }
        return;
    }

    // Numeric / char leaf: this is the anchor path that reaches
    // Mat_VarRead73 -> Mat_H5ReadData -> H5Dread -> ... -> memcpy.
    Mat_VarReadDataAll(mat, matvar);
    check_consistency(matvar);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Same bytes-to-API mapping as the reference harness: raw file bytes.
    FuzzerTemporaryFile temp_file(data, size);

    mat_t *mat = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (mat == nullptr)
        return 0;

    // EXPLORE BEFORE ANCHOR: first pass drives only the *info* readers and
    // the directory query — these parse the HDF5 structure (Mat_H5ReadDims,
    // dimension/class decoding) without yet hitting the overflow-prone data
    // read, so on the vulnerable build this coverage is recorded before the
    // crash in the second pass.
    size_t ndir = 0;
    char **dir = Mat_GetDir(mat, &ndir);
    Mat_Rewind(mat);

    if (dir != nullptr && ndir > 0) {
        // Named-variable route into ReadData -> Mat_VarRead73.
        // Pick a subset of names driven by the fuzzed bytes so mutations can
        // steer which variable (and thus which class/geometry) is read.
        size_t start = 0;
        if (size > 0)
            start = (size_t)data[0] % ndir;
        for (size_t k = 0; k < ndir; k++) {
            size_t idx = (start + k) % ndir;
            if (dir[idx] == nullptr)
                continue;
            // Info-only first (safe), then data (anchor).
            matvar_t *info = Mat_VarReadInfo(mat, dir[idx]);
            if (info != nullptr) {
                Mat_VarGetSize(info);
                Mat_VarFree(info);
            }
            // Full read by name: routes through ReadData() (internal) into
            // Mat_VarRead73, the crash frame.
            matvar_t *full = Mat_VarRead(mat, dir[idx]);
            if (full != nullptr) {
                check_consistency(full);
                Mat_VarFree(full);
            }
        }
    }

    Mat_Rewind(mat);

    // ANCHOR: the sequential next-info + data-all walk, matching the recorded
    // PoC's traversal, but with the consistency oracle applied to every leaf.
    matvar_t *matvar = nullptr;
    while ((matvar = Mat_VarReadNextInfo(mat)) != nullptr) {
        explore_variable(mat, matvar);
        Mat_VarFree(matvar);
    }

    Mat_Close(mat);
    return 0;
}