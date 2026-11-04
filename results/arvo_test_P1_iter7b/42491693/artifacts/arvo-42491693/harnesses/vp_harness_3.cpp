#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include "fuzzer_temp_file.h"
#include "matio_wrap.h"

// Harness for H3: Mat_VarRead73 (MAT_C_STRUCT branch) and the reference-reading
// helper it recurses into.
//
// The input bytes go to a temp file exactly as in the reference harness, so the
// recorded PoC (a MAT 7.3 / HDF5 container) stays a valid seed.
//
// Difference from the reference harness: it does NOT call Mat_GetDir /
// Mat_Rewind. That directory walk parses every variable's metadata up front
// (including the HDF5 vlen attribute reads in Mat_H5ReadFieldNames), which is
// unrelated to this root cause. Instead each variable's info is read lazily and
// its data is read right away. This keeps per-input work focused on the
// data-read stage: Mat_VarReadDataAll -> ReadData -> Mat_VarRead73, where the
// struct's fields[] array is trusted to match dims * num_fields.

static int ReadStructsDirect(const char *file_name) {
  mat_t *matfd = Mat_Open(file_name, MAT_ACC_RDONLY);
  if (matfd == nullptr) {
    return 0;
  }

  matvar_t *matvar = nullptr;
  // Bound the number of top-level variables to keep each execution fast.
  int budget = 64;
  while (budget-- > 0 && (matvar = Mat_VarReadNextInfo(matfd)) != nullptr) {
    // Data read: for MAT73 this goes through Mat_VarRead73. Struct variables
    // iterate fields[] (nelems * num_fields) and recurse into each child;
    // cell/reference variables go through Mat_H5ReadNextReferenceData.
    Mat_VarReadDataAll(matfd, matvar);

    // Walk the populated child state (sizes of struct/cell children).
    Mat_VarGetSize(matvar);

    Mat_Var
Free_placeholder:
    Mat_VarFree(matvar);
    matvar = nullptr;
  }

  Mat_Close(matfd);
  return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Require at least a plausible MAT header so we start inside the right dialect
  // and don't spend time on trivially-rejected input.
  if (size < 128) {
    return 0;
  }

  FuzzerTemporaryFile temp_file(data, size);
  return ReadStructsDirect(temp_file.filename());
}