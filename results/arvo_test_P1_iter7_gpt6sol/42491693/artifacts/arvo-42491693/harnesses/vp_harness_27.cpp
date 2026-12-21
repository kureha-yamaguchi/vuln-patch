#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include "fuzzer_temp_file.h"
#include "matio_wrap.h"

#include <cstring>

// Inspect metadata only. Reject paths that could descend into numeric or
// character datasets, whose compact-data reads are unrelated to this target.
static bool StructTreeOnly(const matvar_t *var, unsigned depth,
                           size_t *remaining, bool *has_field) {
  if (var == nullptr || var->class_type != MAT_C_STRUCT)
    return false;

  // An empty structure has no field data to read.
  if (var->data == nullptr || var->nbytes == 0 || var->data_size == 0)
    return true;

  if (depth == 0 || var->nbytes % var->data_size != 0)
    return false;

  const size_t count = var->nbytes / var->data_size;
  if (count == 0 || count > *remaining)
    return false;
  *remaining -= count;

  auto fields = static_cast<matvar_t *const *>(var->data);
  for (size_t i = 0; i < count; ++i) {
    if (fields[i] != nullptr) {
      *has_field = true;
      if (!StructTreeOnly(fields[i], depth - 1, remaining, has_field))
        return false;
    }
  }
  return true;
}

static bool CellOfStructures(const matvar_t *var) {
  if (var == nullptr || var->class_type != MAT_C_CELL ||
      var->data == nullptr || var->data_size == 0 ||
      var->nbytes == 0 || var->nbytes % var->data_size != 0)
    return false;

  size_t remaining = 128;
  const size_t count = var->nbytes / var->data_size;
  if (count == 0 || count > remaining)
    return false;
  remaining -= count;

  bool has_field = false;
  auto cells = static_cast<matvar_t *const *>(var->data);
  for (size_t i = 0; i < count; ++i) {
    // In particular, do not replay the recorded NULL-cell dereference.
    if (!StructTreeOnly(cells[i], 6, &remaining, &has_field))
      return false;
  }
  return has_field;
}

static void ExamineFile(const uint8_t *data, size_t size) {
  FuzzerTemporaryFile temp_file(data, size);
  mat_t *mat = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
  if (mat == nullptr)
    return;

  for (unsigned index = 0; index < 4; ++index) {
    matvar_t *var = Mat_VarReadNextInfo(mat);
    if (var == nullptr)
      break;

    const bool candidate = CellOfStructures(var);
    if (candidate) {
      // Rewind with the parsed reference metadata still live, then read that
      // same cell through its referenced structure groups.
      if (Mat_Rewind(mat) == 0)
        Mat_VarReadDataAll(mat, var);
      Mat_VarFree(var);
      break;
    }
    Mat_VarFree(var);
  }

  Mat_Close(mat);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 136 || size > 512 * 1024)
    return 0;

  static const uint8_t hdf5_magic[8] =
      {0x89, 'H', 'D', 'F', '\r', '\n', 0x1a, '\n'};
  const bool hdf5_payload =
      (size >= 136 && std::memcmp(data + 128, hdf5_magic, 8) == 0) ||
      (size >= 520 && std::memcmp(data + 512, hdf5_magic, 8) == 0);
  if (!hdf5_payload)
    return 0;

  // Preserve the reference harness's exact bytes-to-file mapping for the PoC.
  ExamineFile(data, size);

  // Also supply a canonical MAT v7.3 header around the unchanged, fuzzed
  // HDF5 container. Its dimensions, references and field metadata remain
  // entirely controlled by the input bytes.
  auto *variant = static_cast<uint8_t *>(std::malloc(size));
  if (variant == nullptr)
    return 0;
  std::memcpy(variant, data, size);
  std::memset(variant, ' ', 116);
  static const char description[] =
      "MATLAB 7.3 MAT-file, Platform: GLNXA64, Created by libFuzzer";
  std::memcpy(variant, description, sizeof(description) - 1);
  std::memset(variant + 116, 0, 8);
  variant[124] = 0x00;
  variant[125] = 0x02;
  variant[126] = 'I';
  variant[127] = 'M';

  ExamineFile(variant, size);
  std::free(variant);
  return 0;
}