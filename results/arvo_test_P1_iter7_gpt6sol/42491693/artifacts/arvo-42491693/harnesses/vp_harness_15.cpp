#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include "fuzzer_temp_file.h"
#include "matio_wrap.h"

#include <cstring>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Keep the recorded MAT v7.3 file as raw input. Reject other formats and
  // substantially different container shapes before HDF5 reads metadata.
  static const uint8_t hdf5_magic[] = {
      0x89, 'H', 'D', 'F', '\r', '\n', 0x1a, '\n'};
  if (size < 30000 || size > 45000 ||
      std::memcmp(data + 512, hdf5_magic, sizeof(hdf5_magic)) != 0)
    return 0;

  FuzzerTemporaryFile temp_file(data, size);
  mat_t *mat = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
  if (mat == nullptr)
    return 0;

  // Read only the first variable: repeated metadata traversal needlessly
  // exposes malformed variable-length attributes unrelated to this test.
  matvar_t *var = Mat_VarReadNextInfo(mat);
  if (var == nullptr) {
    Mat_Close(mat);
    return 0;
  }

  if (var->class_type != MAT_C_CELL && var->class_type != MAT_C_STRUCT) {
    Mat_VarFree(var);
    Mat_Close(mat);
    return 0;
  }

  // Exercise the print consumer before the known data-read crash can stop
  // execution. The file itself controls dimensions, fields, and references.
  Mat_VarPrint(var, 0);
  const int read_result = Mat_VarReadDataAll(mat, var);
  if (read_result == MATIO_E_NO_ERROR)
    Mat_VarPrint(var, static_cast<int>(data[0]));

  Mat_VarFree(var);
  Mat_Close(mat);

  // Preserve the reference harness's raw bytes-to-filename API mapping.
  // Avoid a second metadata pass when the first data read rejected the file.
  if (read_result == MATIO_E_NO_ERROR)
    return MatioRead(temp_file.filename());
  return 0;
}