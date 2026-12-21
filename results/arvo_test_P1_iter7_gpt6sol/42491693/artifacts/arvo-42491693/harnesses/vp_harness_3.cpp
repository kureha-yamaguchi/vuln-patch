#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include "fuzzer_temp_file.h"
#include "matio_wrap.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Keep the reference harness's byte-for-byte file mapping. Restrict the
  // metadata lookup to MAT v7.3 HDF5 files so it does not exercise unrelated
  // Mat_GetDir cleanup paths for other formats.
  if (size < 520 || data[124] != 0x00 || data[125] != 0x02 ||
      data[126] != 'I' || data[127] != 'M') {
    return 0;
  }

  static const uint8_t hdf5_signature[] = {
      0x89, 'H', 'D', 'F', 0x0d, 0x0a, 0x1a, 0x0a};
  for (size_t i = 0; i < sizeof(hdf5_signature); ++i) {
    if (data[512 + i] != hdf5_signature[i])
      return 0;
  }

  FuzzerTemporaryFile temp_file(data, size);

  mat_t *mat = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
  if (mat != nullptr) {
    size_t count = 0;
    char **names = Mat_GetDir(mat, &count);
    if (names != nullptr) {
      // Read named variables before the reference harness's sequential path,
      // so the seed can reach the distinct Mat_VarRead entry point first.
      for (size_t i = 0; i < count && i < 64; ++i) {
        if (names[i] == nullptr)
          continue;
        matvar_t *var = Mat_VarRead(mat, names[i]);
        if (var != nullptr)
          Mat_VarFree(var);
      }
    }
    Mat_Close(mat);
  }

  return MatioRead(temp_file.filename());
}