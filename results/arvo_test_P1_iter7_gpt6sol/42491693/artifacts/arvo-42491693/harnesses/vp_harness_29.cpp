#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include "fuzzer_temp_file.h"
#include "matio_wrap.h"

// Inspect metadata only. Do not enter H5Dread for numeric or character
// children: those reads can exercise an unrelated HDF5 compact-dataset bug.
static int StructuralReferenceOnly(const matvar_t *var, unsigned depth) {
  if (var == nullptr || var->internal == nullptr)
    return 1;
  if (depth >= 16)
    return 0;

  if (var->class_type != MAT_C_CELL && var->class_type != MAT_C_STRUCT)
    return -1;

  size_t elements = 1;
  if (Mat_MulDims(var, &elements) != 0 || elements > 512)
    return 0;

  size_t slots = elements;
  if (var->class_type == MAT_C_STRUCT) {
    const size_t fields = var->internal->num_fields;
    if (fields == 0)
      return 0;
    if (elements > 512 / fields)
      return 0;
    slots *= fields;
  }

  if (slots == 0)
    return 0;
  if (var->data == nullptr)
    return var->class_type == MAT_C_CELL ? 1 : 0;

  // An inconsistent slot count is itself relevant to the child-array
  // assumption. Do not inspect beyond the capacity described by metadata.
  if (slots > var->nbytes / sizeof(matvar_t *))
    return 1;

  auto children = static_cast<matvar_t *const *>(var->data);
  int structural = var->class_type == MAT_C_CELL ? 1 : 0;
  for (size_t i = 0; i < slots; ++i) {
    if (children[i] == nullptr) {
      if (var->class_type == MAT_C_CELL)
        structural = 1;
      continue;
    }
    const int child = StructuralReferenceOnly(children[i], depth + 1);
    if (child < 0)
      return -1;
    if (child > 0)
      structural = 1;
  }
  return structural;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size > 1024 * 1024)
    return 0;

  // Preserve the reference harness's byte-to-file mapping, including every
  // byte of the recorded PoC.
  FuzzerTemporaryFile temp_file(data, size);
  mat_t *mat = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
  if (mat == nullptr)
    return 0;

  size_t target = 0;
  bool found = false;
  for (size_t index = 0; index < 64; ++index) {
    matvar_t *info = Mat_VarReadNextInfo(mat);
    if (info == nullptr)
      break;
    const int shape = StructuralReferenceOnly(info, 0);
    Mat_VarFree(info);
    if (shape > 0) {
      target = index;
      found = true;
      break;
    }
  }

  if (found) {
    // First exercise the read-next entry point, which the reference harness
    // does not call, on the selected variable.
    Mat_Rewind(mat);
    bool positioned = true;
    for (size_t i = 0; i < target; ++i) {
      matvar_t *skip = Mat_VarReadNextInfo(mat);
      if (skip == nullptr) {
        positioned = false;
        break;
      }
      Mat_VarFree(skip);
    }
    if (positioned) {
      matvar_t *value = Mat_VarReadNext(mat);
      if (value != nullptr)
        Mat_VarFree(value);
    }

    // On builds that survive the first route, exercise the explicit
    // info-then-data path on the same unchanged file.
    Mat_Rewind(mat);
    positioned = true;
    for (size_t i = 0; i < target; ++i) {
      matvar_t *skip = Mat_VarReadNextInfo(mat);
      if (skip == nullptr) {
        positioned = false;
        break;
      }
      Mat_VarFree(skip);
    }
    if (positioned) {
      matvar_t *info = Mat_VarReadNextInfo(mat);
      if (info != nullptr) {
        Mat_VarReadDataAll(mat, info);
        Mat_VarFree(info);
      }
    }
  }

  Mat_Close(mat);
  return 0;
}