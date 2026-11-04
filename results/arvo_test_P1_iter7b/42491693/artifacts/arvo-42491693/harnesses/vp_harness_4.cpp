#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include "fuzzer_temp_file.h"
#include "matio_wrap.h"

// Harness H3: drive MAT 7.3 struct variables through
// Mat_VarReadDataAll -> ReadData -> Mat_VarRead73 (MAT_C_STRUCT case).
// The struct case trusts num_fields * dims to describe the fields[] array
// carried in matvar->data.
//
// The byte mapping is identical to the reference harness: the whole fuzz
// input is written verbatim to a temp file and opened with Mat_Open. That
// keeps the recorded PoC a valid seed.
//
// Two differences from the reference harness:
//  * Mat_GetDir is NOT called. It walks every variable's metadata up front,
//    and that is where an unrelated HDF5 vlen-attribute memcpy overlap lives.
//  * Data reads are ordered so struct and cell variables (the containers
//    whose child arrays come from the file) are read in their own pass.
//    Other variables are only read in a later pass.

static int ReadPass(const char *fname, int structs_only) {
  mat_t *matfd = Mat_Open(fname, MAT_ACC_RDONLY);
  if (matfd == nullptr) {
    return 0;
  }

  matvar_t *matvar = nullptr;
  unsigned budget = 64;  // keep per-input work bounded
  while (budget-- > 0 && (matvar = Mat_VarReadNextInfo(matfd)) != nullptr) {
    int is_container = (matvar->class_type == MAT_C_STRUCT ||
                        matvar->class_type == MAT_C_CELL);
    if (!structs_only || is_container) {
      Mat_VarReadDataAll(matfd, matvar);
      Mat_VarGetSize(matvar);
    }
    Mat_VarFree(matvar);
  }

  Mat_Close(matfd);
  return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (data == nullptr || size == 0) {
    return 0;
  }

  FuzzerTemporaryFile temp_file(data, size);
  const char *fname = temp_file.filename();

  // Pass 1: only struct / cell containers get their data read.
  // This targets Mat_VarRead73's MAT_C_STRUCT branch directly.
  ReadPass(fname, 1);

  // Pass 2: read data for every variable on a fresh handle.
  // Struct variables come up again here, after numeric siblings may have
  // been read on the same HDF5 file id.
  ReadPass(fname, 0);

  return 0;
}