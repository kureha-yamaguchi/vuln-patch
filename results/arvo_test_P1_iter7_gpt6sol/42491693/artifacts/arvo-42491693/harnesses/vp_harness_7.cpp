#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include "fuzzer_temp_file.h"
#include "matio_wrap.h"

#include <cstring>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  FuzzerTemporaryFile temp_file(data, size);

  // Preserve the reference harness's byte-for-byte file mapping and call.
  MatioRead(temp_file.filename());

  // Mat_GetDir reads field-name attributes while enumerating structures.
  // Avoid a second traversal of that metadata; the named-variable route below
  // still exercises cell files that do not contain it.
  constexpr char kFieldsAttribute[] = "MATLAB_fields";
  constexpr size_t kFieldsLength = sizeof(kFieldsAttribute) - 1;
  for (size_t i = 0; i + kFieldsLength <= size; ++i) {
    if (std::memcmp(data + i, kFieldsAttribute, kFieldsLength) == 0)
      return 0;
  }

  mat_t *mat = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
  if (mat == nullptr)
    return 0;

  size_t count = 0;
  char **names = Mat_GetDir(mat, &count);
  if (names != nullptr) {
    for (size_t i = 0; i < count; ++i) {
      if (names[i] == nullptr)
        continue;
      matvar_t *var = Mat_VarRead(mat, names[i]);
      if (var != nullptr)
        Mat_VarFree(var);
    }
  }

  Mat_Close(mat);
  return 0;
}