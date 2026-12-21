#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include "fuzzer_temp_file.h"
#include "matio_wrap.h"

#include <cstring>

namespace {

void PrintStructure(matvar_t *var) {
  if (var != nullptr && var->class_type == MAT_C_STRUCT &&
      var->internal != nullptr && var->internal->num_fields != 0) {
    // Do not require data to be non-NULL: that is the assumption under test.
    Mat_VarPrint(var, 1);
  }
}

void PrintReferencedStructures(matvar_t *var) {
  if (var == nullptr || var->class_type != MAT_C_CELL ||
      var->data == nullptr || var->dims == nullptr ||
      var->rank < 1 || var->rank > 4) {
    return;
  }

  // Bound only the harness's walk through cell pointers. The dimensions and
  // field metadata passed to Mat_VarPrint remain unchanged.
  size_t count = 1;
  for (int i = 0; i < var->rank; ++i) {
    if (var->dims[i] > 32 / count) return;
    count *= var->dims[i];
  }

  auto **cells = static_cast<matvar_t **>(var->data);
  for (size_t i = 0; i < count; ++i) {
    PrintStructure(cells[i]);
  }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Restrict this route to MAT v7.3's HDF5 container, rather than sending
  // mutations of other file formats through unrelated metadata decoders.
  static const uint8_t kHdf5Signature[8] = {
      0x89, 'H', 'D', 'F', '\r', '\n', 0x1a, '\n'};
  if (size < 520 || size > (1u << 20) ||
      std::memcmp(data + 512, kHdf5Signature,
                  sizeof(kHdf5Signature)) != 0) {
    return 0;
  }

  // Preserve the reference harness's raw bytes-to-file mapping.
  FuzzerTemporaryFile temp_file(data, size);

  mat_t *mat = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
  if (mat == nullptr) return 0;

  for (unsigned i = 0; i < 4; ++i) {
    matvar_t *var = Mat_VarReadNextInfo(mat);
    if (var == nullptr) break;

    // Exercise the structure printer before data reading can encounter the
    // already-known cell-reference crash.
    PrintStructure(var);
    PrintReferencedStructures(var);

    if (Mat_VarReadDataAll(mat, var) == 0) {
      PrintStructure(var);
      PrintReferencedStructures(var);
    }

    Mat_VarFree(var);
  }

  Mat_Close(mat);

  // Retain the original raw-input anchor after the distinct print route.
  return MatioRead(temp_file.filename());
}