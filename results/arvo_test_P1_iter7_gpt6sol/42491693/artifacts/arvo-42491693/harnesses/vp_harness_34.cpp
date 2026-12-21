#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include "fuzzer_temp_file.h"
#include "matio_wrap.h"

#include <string>
#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 512 || size > (1u << 20))
    return 0;

  FuzzerTemporaryFile temp_file(data, size);

  // Learn names from the initial PoC, not from mutated HDF5 metadata.
  // Repeating Mat_GetDir on mutations can reach an unrelated HDF5
  // attribute-dataspace decoder before the reference-child reader.
  static bool directory_attempted = false;
  static std::vector<std::string> names;
  const bool initial_input = !directory_attempted;

  if (initial_input)
    directory_attempted = true;

  mat_t *mat = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
  if (mat == nullptr)
    return 0;

  if (initial_input) {
    size_t count = 0;
    char **dir = Mat_GetDir(mat, &count);
    if (dir != nullptr) {
      for (size_t i = 0; i < count && i < 32; ++i) {
        if (dir[i] != nullptr)
          names.emplace_back(dir[i]);
      }
    }
  }

  // Named lookup is the route under test. Names are copied while the
  // initial file is open; subsequent inputs still reach Mat_VarRead
  // without repeating Mat_GetDir's unrelated metadata traversal.
  for (const std::string &name : names) {
    matvar_t *var = Mat_VarRead(mat, name.c_str());
    if (var != nullptr)
      Mat_VarFree(var);
  }

  Mat_Close(mat);

  // Preserve the reference harness's byte-for-byte file mapping and
  // anchored call on the initial input, after exercising named lookup.
  if (initial_input && !names.empty())
    return MatioRead(temp_file.filename());

  return 0;
}