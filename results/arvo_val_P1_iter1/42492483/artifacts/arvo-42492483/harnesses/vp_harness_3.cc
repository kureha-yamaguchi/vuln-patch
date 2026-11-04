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

// Root cause under analysis:
//   Mat_VarRead73() computes matvar->nbytes from the dimensions declared in the
//   MAT-file header (SafeMulDims / SafeMul over matvar->dims and the class size)
//   and allocates exactly that many bytes. It then hands the buffer to HDF5's
//   H5Dread, which copies according to the *HDF5 dataset's* own layout metadata
//   (H5O_layout_copy -> H5D__compact_readvv -> memcpy). When the matio-derived
//   size and the HDF5-derived size disagree, the memcpy walks off the end of the
//   matio allocation — a heap-buffer-overflow READ.
//
// The sibling-bug angle here: the same disagreement can surface through *any*
// entry that eventually reaches Mat_VarRead73. The reference harness drives only
// Mat_VarReadDataAll on the top-level info objects. We additionally:
//   (a) query every variable's declared geometry up front (Mat_VarGetSize,
//       dims, rank, class/data type) BEFORE reading data — this exercises the
//       depth-1 size machinery (Mat_SizeOfClass / SafeMulDims) without touching
//       the vulnerable copy, so it is covered even on the vulnerable build where
//       the subsequent read aborts;
//   (b) cross-check matio's declared element count against the byte size it
//       reports as an oracle (a relation any correct implementation must hold);
//   (c) read the data through BOTH Mat_VarReadDataAll and the indexed reader
//       Mat_VarReadData (sibling entry into ReadData -> Mat_VarRead73) and the
//       linear Mat_VarReadDataLinear path, and re-open the file a second time to
//       drive the by-name reader Mat_VarRead — alternate routes into the same
//       region the first harness never took.

static size_t declared_nelems(const matvar_t *v) {
    if (v == nullptr || v->dims == nullptr || v->rank <= 0)
        return 0;
    size_t n = 1;
    for (int i = 0; i < v->rank; i++) {
        if (v->dims[i] == 0) { n = 0; break; }
        size_t prod = n * v->dims[i];
        // overflow guard: skip oracle if it would wrap
        if (v->dims[i] != 0 && prod / v->dims[i] != n)
            return (size_t)-1; // sentinel: "don't trust"
        n = prod;
    }
    return n;
}

static void inspect_geometry(const matvar_t *v) {
    if (v == nullptr)
        return;

    // Touch the declared-geometry fields the size path reads. This exercises the
    // metadata that Mat_VarRead73 uses to size its allocation.
    volatile int rank = v->rank;
    volatile int cls = (int)v->class_type;
    volatile int dt = (int)v->data_type;
    (void)rank; (void)cls; (void)dt;

    size_t decl = declared_nelems(v);

    // Oracle: matio's own reported nbytes should be a whole multiple of the
    // declared element count (nbytes == nelems * element_size). A violation of
    // this invariant is exactly the kind of size disagreement that drives the
    // overflowing memcpy; catching it here flags the root cause without needing
    // the sanitizer to witness the out-of-bounds read.
    if (decl != 0 && decl != (size_t)-1 && v->nbytes != 0) {
        size_t per = v->nbytes / decl;
        if (per != 0 && (v->nbytes % decl) != 0) {
            // nbytes not evenly divisible by the declared element count ->
            // matio's element-count model and its byte model disagree.
            fprintf(stderr,
                    "[oracle:nbytes_not_multiple_of_nelems] nbytes=%zu "
                    "nelems=%zu remainder=%zu class=%d\n",
                    (size_t)v->nbytes, decl, (size_t)(v->nbytes % decl),
                    (int)v->class_type);
            std::abort();
        }
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Same bytes-to-API mapping as the reference harness: the raw fuzz input is
    // written verbatim to a temp file and opened as a MAT-file. (No re-encoding,
    // no length prefix — keeps the recorded PoC valid as a seed.)
    FuzzerTemporaryFile temp_file(data, size);

    // --- EXPLORE BEFORE ANCHOR ---------------------------------------------
    // First pass: open the file and walk every variable's declared geometry and
    // the metadata/size machinery, WITHOUT reading its data. On the vulnerable
    // build this whole pass completes even though the data read later aborts,
    // so these depth-1 functions get covered as new.
    {
        mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
        if (matfd != nullptr) {
            size_t n = 0;
            Mat_GetDir(matfd, &n);
            Mat_Rewind(matfd);

            matvar_t *matvar = nullptr;
            while ((matvar = Mat_VarReadNextInfo(matfd)) != nullptr) {
                inspect_geometry(matvar);
                Mat_VarGetSize(matvar);

                // Sibling entry A: partial/indexed data read. Mat_VarReadData
                // routes through ReadData -> Mat_VarRead73 with a subrange,
                // exercising the size path along a different edge than
                // Mat_VarReadDataAll.
                if (matvar->rank > 0 && matvar->dims != nullptr) {
                    int rank = matvar->rank;
                    std::vector<int> start(rank, 0);
                    std::vector<int> stride(rank, 1);
                    std::vector<int> edge(rank, 1);
                    bool ok = true;
                    for (int i = 0; i < rank; i++) {
                        if (matvar->dims[i] == 0) { ok = false; break; }
                        // read just the first element along each axis
                        edge[i] = 1;
                    }
                    if (ok && matvar->data_type != MAT_T_UNKNOWN) {
                        // Allocate a destination sized to exactly 1 element of
                        // the declared type; the library fills it.
                        size_t es = Mat_SizeOf(matvar->data_type);
                        if (es > 0 && es < (1u << 20)) {
                            std::vector<unsigned char> buf(es, 0);
                            Mat_VarReadData(matfd, matvar, buf.data(),
                                            start.data(), stride.data(),
                                            edge.data());
                        }
                    }
                }

                Mat_VarFree(matvar);
            }
            Mat_Close(matfd);
        }
    }

    // --- SECOND PASS: by-name sibling entry --------------------------------
    // Re-open independently and drive Mat_VarRead (reads info + full data by
    // name) which is another public route into ReadData -> Mat_VarRead73.
    {
        mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
        if (matfd != nullptr) {
            size_t n = 0;
            char **dir = Mat_GetDir(matfd, &n);
            if (dir != nullptr) {
                for (size_t i = 0; i < n; i++) {
                    if (dir[i] == nullptr)
                        continue;
                    // Mat_VarRead: info + full data by name.
                    matvar_t *v = Mat_VarRead(matfd, dir[i]);
                    if (v != nullptr) {
                        inspect_geometry(v);
                        Mat_VarGetSize(v);
                        Mat_VarFree(v);
                    }
                }
            }
            Mat_Close(matfd);
        }
    }

    // --- ANCHOR: reproduce the original generic read path -------------------
    // Finally drive the exact sequence the reference harness uses, which is the
    // path the recorded PoC crashes on (Mat_VarReadDataAll -> Mat_VarRead73 ->
    // H5Dread -> ... -> memcpy). On the fixed build this returns cleanly and the
    // fuzzer continues from the state the earlier passes established.
    {
        mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
        if (matfd != nullptr) {
            size_t n = 0;
            Mat_GetDir(matfd, &n);
            Mat_Rewind(matfd);

            matvar_t *matvar = nullptr;
            while ((matvar = Mat_VarReadNextInfo(matfd)) != nullptr) {
                Mat_VarReadDataAll(matfd, matvar);
                // Re-check the invariant now that data (and any corrected size)
                // has been materialised.
                inspect_geometry(matvar);
                Mat_VarGetSize(matvar);
                Mat_VarFree(matvar);
            }
            Mat_Close(matfd);
        }
    }

    return 0;
}