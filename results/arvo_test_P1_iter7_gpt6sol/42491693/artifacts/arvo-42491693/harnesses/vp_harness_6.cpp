#include <cstddef>
#include <cstdint>
#include <cstdlib>

#include "fuzzer_temp_file.h"
#include "matio_wrap.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  // Preserve the reference harness's byte-for-byte file mapping.
  FuzzerTemporaryFile temp_file(data, size);

  // Exercise named-variable lookup before the generic read path so a failure
  // in Mat_VarRead is observable as that route, not just as MatioRead's route.
  mat_t* mat = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
  if (mat != nullptr) {
    size_t count = 0;
    char** names = Mat_GetDir(mat, &count);
    if (names != nullptr && count != 0 && names[0] != nullptr) {
      matvar_t* var = Mat_VarRead(mat, names[0]);
      if (var != nullptr)
        Mat_VarFree(var);
    }
    Mat_Close(mat);
  }

  // Retain the reference call on the unchanged input, including for files
  // whose directory or named lookup could not be read.
  return MatioRead(temp_file.filename());
}