#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include "fuzzer_temp_file.h"
#include "matio_wrap.h"

#include <cstring>
#include <vector>

namespace {

constexpr uint8_t kHdf5Signature[] = {
    0x89, 'H', 'D', 'F', '\r', '\n', 0x1a, '\n'
};
constexpr size_t kHdf5Offset = 512;

uint64_t ReadLE64(const uint8_t *p) {
  uint64_t value = 0;
  for (unsigned i = 0; i < 8; ++i)
    value |= uint64_t(p[i]) << (8 * i);
  return value;
}

bool IsObjectHeader(const std::vector<uint8_t> &file, uint64_t address) {
  for (uint64_t base : {uint64_t(0), uint64_t(kHdf5Offset)}) {
    if (address > file.size() || base > file.size() - address)
      continue;
    const size_t offset = static_cast<size_t>(address + base);
    if (offset + 4 > file.size())
      continue;

    const uint8_t *p = file.data() + offset;
    if (std::memcmp(p, "OHDR", 4) == 0 ||
        (p[0] == 1 && p[1] == 0 && p[2] == 0 && p[3] == 0))
      return true;
  }
  return false;
}

bool IsReference(const std::vector<uint8_t> &file, size_t offset) {
  return offset + 8 <= file.size() &&
         IsObjectHeader(file, ReadLE64(file.data() + offset));
}

std::vector<size_t> FindReferenceSlots(const std::vector<uint8_t> &file) {
  std::vector<size_t> slots;

  // Look for adjacent object references in the latter part of the file,
  // rather than allowing mutations of HDF5 object headers or heap metadata.
  for (size_t p = file.size() / 2; p + 16 <= file.size(); ++p) {
    const bool first = IsReference(file, p);
    const bool second = IsReference(file, p + 8);
    const bool first_empty = ReadLE64(file.data() + p) == 0;
    const bool second_empty = ReadLE64(file.data() + p + 8) == 0;
    if ((first && (second || second_empty)) ||
        (second && first_empty)) {
      slots.push_back(p);
      slots.push_back(p + 8);
      p += 15;
    }
  }
  return slots;
}

bool ReferenceOnlyMutation(const uint8_t *data, size_t size,
                           const std::vector<uint8_t> &baseline,
                           const std::vector<size_t> &slots) {
  if (size != baseline.size())
    return false;

  std::vector<uint8_t> permitted(size, 0);
  for (size_t p : slots) {
    const uint64_t value = ReadLE64(data + p);
    if (value != 0 && !IsObjectHeader(baseline, value))
      return false;
    for (size_t i = 0; i < 8; ++i)
      permitted[p + i] = 1;
  }

  for (size_t i = 0; i < size; ++i) {
    if (data[i] != baseline[i] && !permitted[i])
      return false;
  }
  return true;
}

bool SmallPrintableArray(matvar_t *var) {
  if (var == nullptr || var->internal == nullptr ||
      var->dims == nullptr || var->rank < 1 || var->rank > 8)
    return false;

  size_t elements = 1;
  return Mat_MulDims(var, &elements) == 0 && elements <= 32;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < kHdf5Offset + sizeof(kHdf5Signature) ||
      size > (1U << 20) ||
      std::memcmp(data + kHdf5Offset, kHdf5Signature,
                  sizeof(kHdf5Signature)) != 0)
    return 0;

  // The first valid input is the supplied PoC. Preserve its HDF5 metadata;
  // subsequent inputs may alter object-reference slots, including making
  // them empty, without fuzzing HDF5's dataset-layout or heap decoders.
  static std::vector<uint8_t> baseline;
  static std::vector<size_t> reference_slots;
  if (baseline.empty()) {
    baseline.assign(data, data + size);
    reference_slots = FindReferenceSlots(baseline);
  } else if (!ReferenceOnlyMutation(data, size, baseline, reference_slots)) {
    return 0;
  }

  FuzzerTemporaryFile temp_file(data, size);
  mat_t *mat = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
  if (mat == nullptr)
    return 0;

  for (unsigned count = 0; count < 8; ++count) {
    matvar_t *var = Mat_VarReadNextInfo(mat);
    if (var == nullptr)
      break;

    // Exercise print-data mode on the cell's parsed children before the
    // known data-reader crash can stop this execution.
    const bool printable = SmallPrintableArray(var);
    if (printable && var->class_type == MAT_C_CELL && var->data != nullptr)
      Mat_VarPrint(var, 1);

    Mat_VarReadDataAll(mat, var);

    if (printable &&
        (var->class_type == MAT_C_STRUCT ||
         var->class_type == MAT_C_CELL))
      Mat_VarPrint(var, 1);

    Mat_VarFree(var);
  }

  Mat_Close(mat);
  return MatioRead(temp_file.filename());
}