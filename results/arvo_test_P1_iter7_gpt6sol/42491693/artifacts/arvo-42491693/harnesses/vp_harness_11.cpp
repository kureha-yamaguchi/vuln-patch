#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include "fuzzer_temp_file.h"
#include "matio_wrap.h"

#include <cstring>
#include <vector>

static matvar_t* FindReferencedStruct(matvar_t* cell) {
  if (cell == nullptr || cell->class_type != MAT_C_CELL ||
      cell->data == nullptr || cell->nbytes < sizeof(matvar_t*)) {
    return nullptr;
  }

  size_t slots = cell->nbytes / sizeof(matvar_t*);
  if (slots > 32) slots = 32;

  auto** children = static_cast<matvar_t**>(cell->data);
  for (size_t i = 0; i < slots; ++i) {
    matvar_t* child = children[i];
    if (child != nullptr && child->class_type == MAT_C_STRUCT &&
        child->data != nullptr && child->rank > 0 && child->dims != nullptr) {
      return child;
    }
  }
  return nullptr;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 128 || size > (1U << 20)) return 0;

  // Preserve the reference harness's exact raw-bytes-to-file mapping.
  FuzzerTemporaryFile raw_file(data, size);

  // Keep the fuzzed HDF5 payload, including its references and field
  // metadata, but give this second route a fixed MAT v7.3 file header.
  // In particular, do not rewrite an HDF5 dataspace.
  std::vector<uint8_t> variant(data, data + size);
  constexpr char kHeader[] = "MATLAB 7.3 MAT-file";
  std::memcpy(variant.data(), kHeader, sizeof(kHeader) - 1);
  variant[124] = 0x00;
  variant[125] = 0x02;
  variant[126] = 'I';
  variant[127] = 'M';
  FuzzerTemporaryFile variant_file(variant.data(), variant.size());

  size_t dimension = 0;
  for (size_t i = 0; i < sizeof(dimension) && i < size; ++i) {
    dimension |= static_cast<size_t>(data[i]) << (8 * i);
  }

  mat_t* mat = Mat_Open(variant_file.filename(), MAT_ACC_RDONLY);
  if (mat != nullptr) {
    for (unsigned attempt = 0; attempt < 4; ++attempt) {
      matvar_t* var = Mat_VarReadNextInfo(mat);
      if (var == nullptr) break;

      if (var->class_type == MAT_C_CELL) {
        matvar_t* referenced_struct = FindReferencedStruct(var);
        if (referenced_struct != nullptr) {
          // Change only parsed, in-memory dimensions. The struct reader must
          // cope with a slot count inconsistent with its parsed field array.
          const size_t original = referenced_struct->dims[0];
          referenced_struct->dims[0] = dimension;
          Mat_VarReadDataAll(mat, referenced_struct);
          referenced_struct->dims[0] = original;
        } else {
          // Exercise the direct public data-read route even when metadata
          // left no usable structure child to select.
          Mat_VarReadDataAll(mat, var);
        }
        Mat_VarFree(var);
        break;
      }

      Mat_VarFree(var);
    }
    Mat_Close(mat);
  }

  // Retain the original PoC anchor, unchanged and after the distinct route.
  return MatioRead(raw_file.filename());
}