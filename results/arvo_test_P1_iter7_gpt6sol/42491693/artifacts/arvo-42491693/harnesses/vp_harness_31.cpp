#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include "fuzzer_temp_file.h"
#include "matio_wrap.h"

#include <cstring>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Keep mutations in the MAT v7.3 dialect and avoid handing unrelated,
  // malformed formats to HDF5's metadata and compact-dataset readers.
  if (size < 520 || size > 131072)
    return 0;

  static const uint8_t hdf5_magic[] = {
      0x89, 'H', 'D', 'F', '\r', '\n', 0x1a, '\n'};
  bool has_hdf5_signature = false;
  for (size_t offset = 128; offset <= 2048 && offset + 8 <= size;
       offset *= 2) {
    if (std::memcmp(data + offset, hdf5_magic, 8) == 0) {
      has_hdf5_signature = true;
      break;
    }
  }
  if (!has_hdf5_signature)
    return 0;

  // The file receives the original input unchanged, including the PoC seed.
  FuzzerTemporaryFile temp_file(data, size);
  mat_t *mat = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
  if (mat == nullptr)
    return 0;

  // Exercise the full-variable entry point before the anchored
  // read-next-info/read-data path. Both operate on the same unchanged file.
  matvar_t *whole = Mat_VarReadNext(mat);
  if (whole != nullptr)
    Mat_VarFree(whole);

  Mat_Rewind(mat);
  matvar_t *var = nullptr;
  while ((var = Mat_VarReadNextInfo(mat)) != nullptr) {
    Mat_VarReadDataAll(mat, var);
    Mat_VarFree(var);
  }

  Mat_Close(mat);
  return 0;
}