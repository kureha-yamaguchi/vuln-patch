#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>
#include "fuzzer_temp_file.h"
#include "matio.h"

#include <cstdio>
#include <cstring>

// Route H3: Mat_Open -> Mat_GetDir (collect names) -> per name:
//   Mat_VarReadInfo(name) (header-only, by-name lookup)
//   Mat_VarRead(name)     (by-name full read -> ReadData -> Mat_VarRead73)
// The PoC bytes are written to the temp file unchanged, exactly as the
// reference harness does, so the recorded MAT 7.3 file remains a valid seed and
// the fuzzer owns the embedded HDF5 dataset metadata (dims / layout).

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (data == nullptr || size < 128) return 0;

  try {
    FuzzerTemporaryFile temp_file(data, size);

    mat_t* matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (matfd == nullptr) {
      return 0;
    }

    // Collect variable names. The returned array is owned by the library;
    // copy names out so later reads cannot invalidate them.
    std::vector<std::string> names;
    size_t n = 0;
    char** dir = Mat_GetDir(matfd, &n);
    if (dir != nullptr) {
      const size_t kMaxNames = 32;
      for (size_t i = 0; i < n && i < kMaxNames; ++i) {
        if (dir[i] != nullptr) names.emplace_back(dir[i]);
      }
    }
    Mat_Rewind(matfd);

    for (size_t i = 0; i < names.size(); ++i) {
      const char* name = names[i].c_str();

      // Header-only lookup by name (different entry point from ReadNextInfo).
      matvar_t* info = Mat_VarReadInfo(matfd, name);
      if (info != nullptr) {
        Mat_VarGetSize(info);
        Mat_VarFree(info);
      }
      Mat_Rewind(matfd);

      // Full by-name read: Mat_VarRead -> ReadData -> Mat_VarRead73 ->
      // H5Dread into a buffer sized from the MATLAB dims.
      matvar_t* var = Mat_VarRead(matfd, name);
      if (var != nullptr) {
        Mat_VarGetSize(var);
        Mat_VarFree(var);
      }
      Mat_Rewind(matfd);
    }

    Mat_Close(matfd);
  } catch (...) {
    return 0;
  }

  return 0;
}