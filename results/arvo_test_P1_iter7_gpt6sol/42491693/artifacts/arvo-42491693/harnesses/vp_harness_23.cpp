#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include "fuzzer_temp_file.h"
#include "matio_wrap.h"

#include <cstring>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // MAT v7.3 files are HDF5 files with a user block. Keep the file bytes
  // unchanged, including the dimensions and reference entries under test.
  static const uint8_t hdf5_magic[] = {
      0x89, 'H', 'D', 'F', '\r', '\n', 0x1a, '\n'};
  if (size < 512 + sizeof(hdf5_magic) ||
      std::memcmp(data + 512, hdf5_magic, sizeof(hdf5_magic)) != 0) {
    return 0;
  }

  FuzzerTemporaryFile original(data, size);
  FuzzerTemporaryFile writable_copy(data, size);

  mat_t *mat = Mat_Open(writable_copy.filename(), MAT_ACC_RDWR);
  if (mat == nullptr) return 0;

  size_t count = 0;
  char **names = Mat_GetDir(mat, &count);

  // Delete only a single, ordinarily named top-level variable. In
  // particular, do not read or free metadata as a preflight for deletion.
  char name[129];
  bool valid = names != nullptr && count == 1 && names[0] != nullptr;
  size_t length = 0;
  if (valid) {
    while (length < sizeof(name) && names[0][length] != '\0') {
      const unsigned char c = static_cast<unsigned char>(names[0][length]);
      const bool letter = (c >= 'A' && c <= 'Z') ||
                          (c >= 'a' && c <= 'z');
      const bool digit = c >= '0' && c <= '9';
      if (!(letter || c == '_' || (length != 0 && digit))) {
        valid = false;
        break;
      }
      ++length;
    }
    if (length == 0 || length == sizeof(name)) valid = false;
  }

  if (!valid) {
    Mat_Close(mat);
    return 0;
  }

  std::memcpy(name, names[0], length);
  name[length] = '\0';

  // This entry point reads variables while rewriting the writable copy.
  Mat_VarDelete(mat, name);
  Mat_Close(mat);

  // The deletion must not change the bytes supplied to the original
  // read-next/data-all path.
  return MatioRead(original.filename());
}