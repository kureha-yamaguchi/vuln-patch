#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include "fuzzer_temp_file.h"
#include "matio_wrap.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Preserve the reference harness's byte-for-byte file mapping.
  FuzzerTemporaryFile temp_file(data, size);

  mat_t *mat = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
  if (mat != nullptr) {
    size_t count = 0;
    char **names = Mat_GetDir(mat, &count);

    if (names != nullptr) {
      for (size_t i = 0; i < count; ++i) {
        if (names[i] == nullptr)
          continue;

        // Exercise named metadata lookup before reading the same variable
        // through the named, data-reading entry point.
        matvar_t *info = Mat_VarReadInfo(mat, names[i]);
        if (info == nullptr)
          continue;
        Mat_VarFree(info);

        matvar_t *var = Mat_VarRead(mat, names[i]);
        if (var != nullptr)
          Mat_VarFree(var);
      }
    }

    Mat_Close(mat);
  }

  // Retain the original route for the unchanged PoC and subsequent mutations.
  return MatioRead(temp_file.filename());
}