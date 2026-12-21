#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include "fuzzer_temp_file.h"
#include "matio_wrap.h"

#include <string>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size > 1024 * 1024)
    return 0;

  // Keep the reference harness's raw bytes-to-file mapping for the anchor.
  FuzzerTemporaryFile original(data, size);

  // Deletion needs a writable file and may replace its contents, so use a
  // separate byte-for-byte copy of the same input.
  FuzzerTemporaryFile writable(data, size);
  mat_t *mat = Mat_Open(writable.filename(), MAT_ACC_RDWR);
  if (mat != nullptr) {
    if (mat->version == MAT_FT_MAT73) {
      size_t count = 0;
      char **dir = Mat_GetDir(mat, &count);
      if (dir != nullptr && count != 0 && dir[0] != nullptr) {
        // Mat_VarDelete may rebuild the directory; retain the parsed name.
        std::string name(dir[0]);
        Mat_VarDelete(mat, name.c_str());
      }
    }
    Mat_Close(mat);
  }

  return MatioRead(original.filename());
}