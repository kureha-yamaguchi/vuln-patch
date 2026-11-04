#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include "fuzzer_temp_file.h"
#include "matio_wrap.h"

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

// Route: instead of only walking variables with Mat_VarReadNextInfo, look each
// variable up BY NAME. Mat_VarRead goes through Mat_VarReadInfo and then
// ReadData -> Mat_VarRead73 -> Mat_H5ReadNextReferenceData. The info and data
// steps are then split again (Mat_VarReadInfo followed by Mat_VarReadDataAll).
// Last comes the generic sequential walk used by the reference harness.
static void ReadByName(const char *file_name) {
  mat_t *matfd = Mat_Open(file_name, MAT_ACC_RDONLY);
  if (matfd == nullptr)
    return;

  std::vector<std::string> names;
  size_t n = 0;
  char **dir = Mat_GetDir(matfd, &n);
  if (dir != nullptr) {
    for (size_t i = 0; i < n && i < 64; i++) {
      if (dir[i] != nullptr)
        names.emplace_back(dir[i]);
    }
  }

  for (const std::string &name : names) {
    // 1) One-shot read by name: Mat_VarReadInfo + ReadData internally.
    matvar_t *v = Mat_VarRead(matfd, name.c_str());
    if (v != nullptr) {
      Mat_VarGetSize(v);
      Mat_VarFree(v);
    }

    // 2) Info lookup by name, then read the data into that info struct.
    matvar_t *info = Mat_VarReadInfo(matfd, name.c_str());
    if (info != nullptr) {
      Mat_VarReadDataAll(matfd, info);
      Mat_VarGetSize(info);
      Mat_VarFree(info);
    }
  }

  Mat_Close(matfd);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  FuzzerTemporaryFile temp_file(data, size);

  // New route first: per-name lookup into the HDF5 reference reader.
  ReadByName(temp_file.filename());

  // Then the original sequential walk (anchor).
  return MatioRead(temp_file.filename());
}