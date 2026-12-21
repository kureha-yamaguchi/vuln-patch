#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include "fuzzer_temp_file.h"
#include "matio_wrap.h"

#include <cstring>
#include <vector>

namespace {

size_t FindBytes(const std::vector<uint8_t>& bytes, const char* text,
                 size_t length) {
  for (size_t i = 0; i + length <= bytes.size(); ++i) {
    if (std::memcmp(bytes.data() + i, text, length) == 0) return i;
  }
  return bytes.size();
}

// Keep the fuzzed HDF5 body, but give the second file a canonical MAT v7.3
// header and vary a dataspace near its structure-field metadata.
std::vector<uint8_t> MakeVariant(const uint8_t* data, size_t size) {
  std::vector<uint8_t> bytes(data, data + size);
  if (size < 512) return bytes;

  static const char kHeader[] = "MATLAB 7.3 MAT-file";
  std::memset(bytes.data(), ' ', 116);
  std::memcpy(bytes.data(), kHeader, sizeof(kHeader) - 1);
  std::memset(bytes.data() + 116, 0, 8);
  bytes[124] = 0;
  bytes[125] = 2;
  bytes[126] = 'I';
  bytes[127] = 'M';

  static const uint8_t kHdf5Signature[] = {
      0x89, 'H', 'D', 'F', '\r', '\n', 0x1a, '\n'};
  size_t signature = bytes.size();
  for (size_t i = 128; i + sizeof(kHdf5Signature) <= size; ++i) {
    if (std::memcmp(bytes.data() + i, kHdf5Signature,
                    sizeof(kHdf5Signature)) == 0) {
      signature = i;
      break;
    }
  }
  if (signature == bytes.size()) return bytes;

  size_t marker = FindBytes(bytes, "MATLAB_fields", 13);
  if (marker == bytes.size()) marker = FindBytes(bytes, "struct", 6);
  if (marker == bytes.size()) return bytes;

  // An older HDF5 object-header dataspace message has type 1, followed by
  // its message header; the extent values begin 16 bytes after that header.
  // Select one close to the structure metadata rather than rewriting every
  // dataset in the file.
  size_t selected = bytes.size();
  size_t distance = bytes.size();
  for (size_t i = signature + sizeof(kHdf5Signature);
       i + 32 <= bytes.size(); ++i) {
    if (bytes[i] != 1 || bytes[i + 1] != 0 ||
        (bytes[i + 8] != 1 && bytes[i + 8] != 2) ||
        bytes[i + 9] < 2 || bytes[i + 9] > 4) {
      continue;
    }
    const size_t message_size =
        static_cast<size_t>(bytes[i + 2]) |
        (static_cast<size_t>(bytes[i + 3]) << 8);
    if (message_size < 8 + static_cast<size_t>(bytes[i + 9]) * 8)
      continue;
    const size_t here = i > marker ? i - marker : marker - i;
    if (here < distance && here <= 8192) {
      distance = here;
      selected = i;
    }
  }

  if (selected != bytes.size() && size >= 16) {
    // Both 64-bit extents are taken verbatim from fuzz input: overflow,
    // zero, and very large field-reference arrays remain reachable.
    std::memcpy(bytes.data() + selected + 16, data, 16);
  }
  return bytes;
}

void ReadInfoAndData(const char* filename) {
  mat_t* mat = Mat_Open(filename, MAT_ACC_RDONLY);
  if (mat == nullptr) return;

  // This explicit info-then-data route also reads referenced structure
  // children, without relying on MatioRead's directory traversal.
  for (unsigned i = 0; i < 16; ++i) {
    matvar_t* var = Mat_VarReadNextInfo(mat);
    if (var == nullptr) break;
    if (var->class_type == MAT_C_CELL || var->class_type == MAT_C_STRUCT)
      Mat_VarReadDataAll(mat, var);
    Mat_VarFree(var);
  }
  Mat_Close(mat);
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 128 || size > (1u << 20)) return 0;

  // The raw file retains precisely the reference harness's bytes-to-file
  // mapping, including for the recorded seed.
  FuzzerTemporaryFile raw(data, size);

  std::vector<uint8_t> variant = MakeVariant(data, size);
  FuzzerTemporaryFile structured(variant.data(), variant.size());
  ReadInfoAndData(structured.filename());
  ReadInfoAndData(raw.filename());

  return MatioRead(raw.filename());
}