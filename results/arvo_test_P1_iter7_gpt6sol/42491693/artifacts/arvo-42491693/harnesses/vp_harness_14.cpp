#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include "fuzzer_temp_file.h"
#include "matio_wrap.h"

#include <cstdio>
#include <cstring>
#include <vector>

namespace {

void PrintVariables(const char *filename, bool read_data) {
  mat_t *mat = Mat_Open(filename, MAT_ACC_RDONLY);
  if (mat == nullptr)
    return;

  // Print metadata before reading: the recorded PoC crashes during the read,
  // so this gives the print path a chance to examine its parsed children.
  for (unsigned count = 0; count < 32; ++count) {
    matvar_t *var = Mat_VarReadNextInfo(mat);
    if (var == nullptr)
      break;

    if (!read_data) {
      if (var->class_type == MAT_C_CELL || var->class_type == MAT_C_STRUCT)
        Mat_VarPrint(var, 1);
    } else {
      Mat_VarReadDataAll(mat, var);
      if (var->class_type == MAT_C_CELL || var->class_type == MAT_C_STRUCT)
        Mat_VarPrint(var, 1);
    }

    Mat_VarFree(var);
  }

  Mat_Close(mat);
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  static const bool quiet = [] {
    (void)std::freopen("/dev/null", "w", stdout);
    return true;
  }();
  (void)quiet;

  // Preserve the reference harness's raw bytes-to-file mapping for the PoC.
  FuzzerTemporaryFile raw_file(data, size);
  PrintVariables(raw_file.filename(), false);

  // Construct a second MAT v7.3 container when the input supplies an HDF5
  // payload at the standard offset. Its cell references, structure fields,
  // dimensions, and referenced objects remain entirely fuzz-controlled.
  static const uint8_t hdf5_magic[8] = {
      0x89, 'H', 'D', 'F', 0x0d, 0x0a, 0x1a, 0x0a};
  if (size >= 520 && std::memcmp(data + 512, hdf5_magic, 8) == 0) {
    std::vector<uint8_t> variant(data, data + size);
    std::memset(variant.data(), ' ', 116);
    static const char header[] = "MATLAB 7.3 MAT-file";
    std::memcpy(variant.data(), header, sizeof(header) - 1);
    std::memset(variant.data() + 116, 0, 8);
    variant[124] = 0x00;
    variant[125] = 0x02;
    variant[126] = 'I';
    variant[127] = 'M';

    FuzzerTemporaryFile variant_file(variant.data(), variant.size());
    PrintVariables(variant_file.filename(), false);
    PrintVariables(variant_file.filename(), true);
  }

  // Keep the original API anchor and its unchanged raw input.
  MatioRead(raw_file.filename());

  // On builds where the reference read survives, exercise print-data mode on
  // the same parsed variables after the reference reader has populated them.
  PrintVariables(raw_file.filename(), true);
  return 0;
}