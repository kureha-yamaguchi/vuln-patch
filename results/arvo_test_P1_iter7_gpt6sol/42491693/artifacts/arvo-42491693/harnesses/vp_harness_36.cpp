#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include "fuzzer_temp_file.h"
#include "matio_wrap.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Preserve the reference target's byte-for-byte file mapping and call.
  FuzzerTemporaryFile temp_file(data, size);
  MatioRead(temp_file.filename());

  // On builds where the initial read completes, exercise named-variable
  // lookup on the same file rather than deriving a name from fuzz bytes.
  mat_t *mat = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
  if (mat == nullptr)
    return 0;

  if (mat->version == MAT_FT_MAT73) {
    size_t count = 0;
    char **names = Mat_GetDir(mat, &count);
    if (names != nullptr && count != 0 && names[0] != nullptr) {
      matvar_t *var = Mat_VarRead(mat, names[0]);
      if (var != nullptr)
        Mat_VarFree(var);
    }
  }

  Mat_Close(mat);
  return 0;
}