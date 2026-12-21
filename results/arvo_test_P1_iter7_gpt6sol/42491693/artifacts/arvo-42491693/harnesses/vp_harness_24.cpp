#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include "fuzzer_temp_file.h"
#include "matio_wrap.h"

#include <cstring>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Keep an untouched copy for the reference harness's exact read path.
  FuzzerTemporaryFile original(data, size);
  FuzzerTemporaryFile writable(data, size);

  mat_t *mat = Mat_Open(writable.filename(), MAT_ACC_RDWR);
  if (mat != nullptr) {
    size_t count = 0;
    char **names = Mat_GetDir(mat, &count);

    // Restrict deletion to a single named variable. Deletion reads variables
    // before rewriting the file; multiple or unnamed variables can instead
    // lead to an unrelated failure in its name-comparison path.
    if (names != nullptr && count == 1 && names[0] != nullptr &&
        names[0][0] != '\0') {
      const size_t length = std::strlen(names[0]);
      char *name = static_cast<char *>(std::malloc(length + 1));
      if (name != nullptr) {
        std::memcpy(name, names[0], length + 1);
        Mat_VarDelete(mat, name);
        std::free(name);
      }
    }

    Mat_Close(mat);
  }

  // Deletion may rewrite its file; read the separate, byte-for-byte original.
  return MatioRead(original.filename());
}