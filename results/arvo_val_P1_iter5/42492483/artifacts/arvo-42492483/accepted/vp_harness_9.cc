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

// H6 route: drive the recorded MAT v7.3 (HDF5) PoC bytes into the HDF5
// contiguous/compact dataset read path, but reach it through the
// directory-name -> Mat_VarRead(mat, name) entry point rather than only the
// generic Mat_VarReadNextInfo loop used by the reference harness.
//
// Mat_VarRead(mat, name) -> ReadData -> Mat_VarRead73 -> H5Dopen/H5Dread ->
//   H5D__read -> H5D__contig_read / H5D__scatgath_read -> H5VM_memcpyvv ->
//   memcpy. This also drives struct/cell field datasets through the
//   Mat_H5ReadNextReferenceData reference-dereference path which the generic
//   loop does not fully exercise.
//
// The PoC byte-to-API mapping is preserved exactly: the whole (data, size)
// buffer becomes the on-disk MAT file passed to Mat_Open, with no prefix
// consumed and no re-encoding.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  FuzzerTemporaryFile temp_file(data, size);

  mat_t* matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
  if (matfd == nullptr) {
    return 0;
  }

  // NEW ROUTE: enumerate the variable names from the directory, then read each
  // one by name via Mat_VarRead(). This takes the named-open path
  // (H5Dopen on matvar->internal->hdf5_name) into Mat_VarRead73, exercising
  // the contiguous/compact dataset read where the HDF5 layout extent may
  // exceed the matio-computed destination size (the H6 sibling site).
  size_t n = 0;
  char** dir = Mat_GetDir(matfd, &n);
  if (dir != nullptr) {
    for (size_t i = 0; i < n; i++) {
      if (dir[i] == nullptr) {
        continue;
      }
      // Mat_VarRead -> ReadData -> Mat_VarRead73 (reads full data for the
      // named variable; drives H5Dread of the backing dataset).
      matvar_t* mv = Mat_VarRead(matfd, dir[i]);
      if (mv != nullptr) {
        Mat_VarGetSize(mv);
        Mat_VarFree(mv);
      }
    }
  }

  // Also exercise the info-then-read-all path, which reaches struct/cell
  // reference datasets (Mat_H5ReadNextReferenceData). Keep the reference
  // harness's exact byte-to-API shape for the generic iteration so the
  // recorded PoC still lands on the anchored read.
  Mat_Rewind(matfd);

  matvar_t* matvar = nullptr;
  while ((matvar = Mat_VarReadNextInfo(matfd)) != nullptr) {
    Mat_VarReadDataAll(matfd, matvar);
    Mat_VarGetSize(matvar);
    Mat_VarFree(matvar);
  }

  Mat_Close(matfd);

  return 0;
}