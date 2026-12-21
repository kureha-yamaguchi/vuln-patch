#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include "fuzzer_temp_file.h"
#include "matio_wrap.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  // Preserve the reference harness's byte-for-byte file mapping.
  FuzzerTemporaryFile temp_file(data, size);

  // Exercise named-variable lookup before the reference harness's read-next
  // path, so a seeded crash can reach Mat_VarRead through this distinct route.
  mat_t* mat = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
  if (mat != nullptr) {
    size_t count = 0;
    char** names = Mat_GetDir(mat, &count);
    if (names != nullptr) {
      for (size_t i = 0; i < count && i < 32; ++i) {
        if (names[i] == nullptr) continue;
        matvar_t* var = Mat_VarRead(mat, names[i]);
        if (var != nullptr) Mat_VarFree(var);
      }
    }
    Mat_Close(mat);
  }

  return MatioRead(temp_file.filename());
}