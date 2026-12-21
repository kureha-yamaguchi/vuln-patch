#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include "fuzzer_temp_file.h"
#include "matio_wrap.h"

#include <cstring>
#include <vector>

namespace {

bool IsHdf5AtMat73Offset(const uint8_t* data, size_t size) {
  static const uint8_t signature[] = {
      0x89, 'H', 'D', 'F', '\r', '\n', 0x1a, '\n'};
  return size >= 520 && std::memcmp(data + 512, signature, 8) == 0;
}

// Inspect only slots that the parsed metadata says are present. In particular,
// do not alter an HDF5 dataspace: the variant is applied to the matvar metadata
// after HDF5 has finished reading it.
matvar_t* FindReferencedStruct(matvar_t* var, unsigned depth) {
  if (var == nullptr) return nullptr;
  if (var->class_type == MAT_C_STRUCT)
    return var->data != nullptr ? var : nullptr;

  if (depth == 0 || var->class_type != MAT_C_CELL ||
      var->data == nullptr || var->data_size != sizeof(matvar_t*)) {
    return nullptr;
  }

  size_t count = 1;
  if (Mat_MulDims(var, &count) != 0 || count > 32 ||
      count > var->nbytes / sizeof(matvar_t*)) {
    return nullptr;
  }

  auto** cells = static_cast<matvar_t**>(var->data);
  for (size_t i = 0; i < count; ++i) {
    if (matvar_t* found = FindReferencedStruct(cells[i], depth - 1))
      return found;
  }
  return nullptr;
}

void ReadReferencedStruct(const char* filename, uint32_t fuzz_dimension) {
  mat_t* mat = Mat_Open(filename, MAT_ACC_RDONLY);
  if (mat == nullptr) return;

  for (unsigned i = 0; i < 8; ++i) {
    matvar_t* var = Mat_VarReadNextInfo(mat);
    if (var == nullptr) break;

    matvar_t* structure = FindReferencedStruct(var, 3);
    if (structure != nullptr && structure->rank > 0 &&
        structure->dims != nullptr) {
      // Exercise Mat_VarRead73's structure-field traversal with the complete
      // fuzz-controlled dimension range. The field references and field-name
      // metadata still come from the input HDF5 container.
      const size_t original_dimension = structure->dims[0];
      structure->dims[0] = fuzz_dimension;
      Mat_VarReadDataAll(mat, structure);
      structure->dims[0] = original_dimension;
      Mat_VarFree(var);
      break;
    }

    Mat_VarFree(var);
  }

  Mat_Close(mat);
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 4 || size > (1U << 20)) return 0;

  const uint32_t fuzz_dimension =
      uint32_t(data[0]) |
      (uint32_t(data[1]) << 8) |
      (uint32_t(data[2]) << 16) |
      (uint32_t(data[3]) << 24);

  // Preserve the reference harness's exact raw-input-to-file mapping for the
  // recorded PoC and for subsequent mutations.
  FuzzerTemporaryFile raw_file(data, size);

  if (IsHdf5AtMat73Offset(data, size)) {
    // Build a MAT v7.3 container around the input's HDF5 content without
    // changing its dataspaces or reference objects. Mutations of the input
    // supply the cell, structure, field, and reference metadata.
    std::vector<uint8_t> variant(data, data + size);
    std::memset(variant.data(), ' ', 116);
    static const char description[] = "MATLAB 7.3 MAT-file";
    std::memcpy(variant.data(), description, sizeof(description) - 1);
    std::memset(variant.data() + 116, 0, 8);
    variant[124] = 0x00;
    variant[125] = 0x02;
    variant[126] = 'I';
    variant[127] = 'M';

    FuzzerTemporaryFile variant_file(variant.data(), variant.size());
    ReadReferencedStruct(variant_file.filename(), fuzz_dimension);
  }

  return MatioRead(raw_file.filename());
}