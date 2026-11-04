#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include "fuzzer_temp_file.h"
#include "matio_wrap.h"

#include <string>
#include <vector>

// Harness H3: drive MAT 7.3 (HDF5) variables, and struct variables in
// particular, through Mat_VarRead73's MAT_C_STRUCT branch along two public
// routes:
//   1) Mat_VarReadNextInfo -> Mat_VarReadDataAll -> ReadData -> Mat_VarRead73
//      (same as the reference harness, after Mat_GetDir/Mat_Rewind)
//   2) Mat_VarRead(name), which builds its own info state through the
//      read-by-name path and then calls ReadData -> Mat_VarRead73.
// The raw fuzz bytes are written to the temp file unchanged, exactly as the
// reference harness does, so the recorded PoC stays a valid seed. libFuzzer
// mutates the HDF5 struct/cell metadata (dims, field counts, references)
// directly.

static const size_t kMaxNames = 16;

static void ReadPassNextInfo(mat_t *matfd) {
  matvar_t *matvar = nullptr;
  size_t count = 0;
  while ((matvar = Mat_VarReadNextInfo(matfd)) != nullptr) {
    Mat_VarReadDataAll(matfd, matvar);
    // Mat_VarGetSize recurses into struct fields and cell elements, so it
    // re-walks the child array that Mat_VarRead73 populated.
    Mat_VarGetSize(matvar);
    Mat_VarFree(matvar);
    if (++count > 256)
      break;
  }
}

static void ReadPassByName(mat_t *matfd, const std::vector<std::string> &names) {
  for (const std::string &nm : names) {
    if (nm.empty())
      continue;
    matvar_t *mv = Mat_VarRead(matfd, nm.c_str());
    if (mv != nullptr) {
      Mat_VarGetSize(mv);
      Mat_VarFree(mv);
    }
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (data == nullptr || size == 0)
    return 0;

  // The last byte picks the order of the two read routes. Nothing is
  // re-encoded; the file content is the fuzz input verbatim.
  const uint8_t mode = data[size - 1];

  FuzzerTemporaryFile temp_file(data, size);

  mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
  if (matfd == nullptr)
    return 0;

  // Collect variable names. The directory array is owned by the mat_t, so
  // copy the names and never free the array itself.
  std::vector<std::string> names;
  {
    size_t n = 0;
    char **dir = Mat_GetDir(matfd, &n);
    if (dir != nullptr) {
      for (size_t i = 0; i < n && names.size() < kMaxNames; ++i) {
        if (dir[i] != nullptr)
          names.emplace_back(dir[i]);
      }
    }
  }
  Mat_Rewind(matfd);

  if ((mode & 1) == 0) {
    // Reference ordering first, then the read-by-name route.
    ReadPassNextInfo(matfd);
    Mat_Rewind(matfd);
    ReadPassByName(matfd, names);
  } else {
    // Read-by-name first, against fresh state, then the sequential route.
    ReadPassByName(matfd, names);
    Mat_Rewind(matfd);
    ReadPassNextInfo(matfd);
  }

  Mat_Close(matfd);
  return 0;
}