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

// H3: ReadData route.
//
// The reference harness drives the PoC through Mat_VarReadNextInfo +
// Mat_VarReadDataAll. This harness keeps the EXACT same byte-to-API mapping
// (the raw (data,size) bytes written verbatim to a temp file, opened RDONLY)
// but drives the parsed state into the region through a DIFFERENT public
// entry point: Mat_VarReadInfo(name) + Mat_VarRead(mat, name). Mat_VarRead
// dispatches through the internal ReadData(), which for a MAT v7.3 file routes
// into Mat_VarRead73 -> H5Dread, exercising the same dims-vs-HDF5-size
// assumption via a route no accepted harness has taken.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  // Keep the reference harness byte-to-API mapping EXACTLY: the whole input is
  // the .mat file, no prefix consumed, no re-encoding.
  FuzzerTemporaryFile temp_file(data, size);

  mat_t* matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
  if (matfd == nullptr) {
    return 0;
  }

  // Walk the directory of variable names, then drive each name through the
  // Mat_VarReadInfo + Mat_VarRead path (ReadData dispatcher). This is the new
  // route: Mat_VarRead -> ReadData -> Mat_VarRead73 -> H5Dread.
  size_t n = 0;
  char** dir = Mat_GetDir(matfd, &n);

  if (dir != nullptr && n > 0) {
    for (size_t i = 0; i < n; i++) {
      if (dir[i] == nullptr) {
        continue;
      }

      // Mat_VarReadInfo reads only the metadata/dims (no bulk data copy),
      // populating the internal hdf5 name/id and the dims that Mat_VarRead73
      // trusts when sizing matvar->data.
      matvar_t* info = Mat_VarReadInfo(matfd, dir[i]);
      if (info == nullptr) {
        continue;
      }
      Mat_VarFree(info);

      // Mat_VarRead re-reads the info AND drives ReadData, which for v7.3
      // calls Mat_VarRead73 and performs the H5Dread into the dims-sized
      // allocation -- the sibling route into the overflow region.
      matvar_t* var = Mat_VarRead(matfd, dir[i]);
      if (var != nullptr) {
        Mat_VarFree(var);
      }
    }
  }

  Mat_Close(matfd);

  return 0;
}