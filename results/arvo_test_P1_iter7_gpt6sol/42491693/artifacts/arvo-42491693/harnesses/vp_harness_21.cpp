#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include "fuzzer_temp_file.h"
#include "matio_wrap.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Keep an unmodified copy for the reference harness's read path.
  FuzzerTemporaryFile anchor(data, size);

  // Deletion needs its own writable copy because it rewrites the MAT file.
  FuzzerTemporaryFile writable(data, size);
  mat_t *mat = Mat_Open(writable.filename(), MAT_ACC_RDWR);
  if (mat != nullptr) {
    size_t count = 0;
    char **names = Mat_GetDir(mat, &count);
    if (names != nullptr && count != 0 && names[0] != nullptr) {
      Mat_VarDelete(mat, names[0]);
    }
    Mat_Close(mat);
  }

  return MatioRead(anchor.filename());
}