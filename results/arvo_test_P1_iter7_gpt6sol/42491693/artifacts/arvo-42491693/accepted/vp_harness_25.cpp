#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include "fuzzer_temp_file.h"
#include "matio_wrap.h"

#include <cstring>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Preserve the reference harness's byte-to-file mapping, including for the
  // recorded PoC. Deletion uses a separate writable copy.
  FuzzerTemporaryFile input(data, size);

  // Mat_VarDelete compares names returned by Mat_VarReadNext. Do not enter
  // that path for damaged headers, which can produce a variable with a NULL
  // name before reference data is read. Still pass those bytes to MatioRead.
  constexpr char kMat73Header[] = "MATLAB 7.3 MAT-file";
  if (size >= sizeof(kMat73Header) - 1 &&
      std::memcmp(data, kMat73Header, sizeof(kMat73Header) - 1) == 0) {
    FuzzerTemporaryFile writable(data, size);
    mat_t *mat = Mat_Open(writable.filename(), MAT_ACC_RDWR);
    if (mat != nullptr) {
      size_t count = 0;
      char **names = Mat_GetDir(mat, &count);

      if (names != nullptr && count == 1 && names[0] != nullptr &&
          names[0][0] != '\0') {
        // Deletion can replace the directory owned by mat. Keep the name
        // independent of that directory throughout the call.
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
  }

  return MatioRead(input.filename());
}