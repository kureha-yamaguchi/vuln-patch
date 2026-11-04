#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include "fuzzer_temp_file.h"
#include "matio_wrap.h"

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

// Walk a variable that has had its data read: descend into struct fields and
// cell elements through the public accessors, and deep-copy it. This touches
// the field/cell arrays that Mat_H5ReadGroupInfo built.
static void WalkVar(matvar_t* var, int depth) {
  if (var == nullptr || depth > 4) return;
  size_t total = Mat_VarGetSize(var);
  (void)total;

  if (var->class_type == MAT_C_STRUCT) {
    unsigned nfields = Mat_VarGetNumberOfFields(var);
    size_t nelems = 1;
    for (inti = 0; i < var->rank; i++)
      nelems *= (var->dims ? var->dims[i] : 1);
    for (unsigned f = 0; f < nfields; f++) {
      char** names = Mat_VarGetStructFieldnames(var);
      if (names != nullptr && names[f] != nullptr) {
        for (size_t e = 0; e < nelems; e++) {
          matvar_t* fv =
              Mat_VarGetStructFieldByName(var, names[f], e);
          WalkVar(fv, depth + 1);
        }
      }
    }
  } else if (var->class_type == MAT_C_CELL) {
    matvar_t** cells = Mat_VarGetCells(var, nullptr);
    (void)cells;
    size_t ncells = 1;
    for (int i = 0; i < var->rank; i++)
      ncells *= (var->dims ? var->dims[i] : 1);
    for (size_t c = 0; c < ncells; c++) {
      matvar_t* cell = Mat_VarGetCell(var, (int)c);
      WalkVar(cell, depth + 1);
    }
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  // Keep the reference harness's bytes-to-API mapping: the fuzzed bytes become
  // a temporary MAT file, opened by Mat_Open. This keeps the recorded PoC a
  // valid seed.
  FuzzerTemporaryFile temp_file(data, size);

  mat_t* mat = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
  if (mat == nullptr) {
    return 0;
  }

  // New route: instead of the generic Mat_VarReadNextInfo loop, use the
  // directory listing + explicit Mat_VarRead to drive each variable through
  // the HDF5 group-info / reference-data path. This exercises
  // Mat_VarGetStructField*/Mat_VarGetCell accessors that the reference harness
  // never touches, and drives the same bytes deep into Mat_VarRead73 ->
  // Mat_H5ReadNextReferenceData via a different public entry point (Mat_VarRead
  // reads info + data in one call rather than ReadNextInfo + ReadDataAll).
  size_t ndir = 0;
  char** dir = Mat_GetDir(mat, &ndir);

  if (dir != nullptr && ndir > 0) {
    for (size_t i = 0; i < ndir; i++) {
      if (dir[i] == nullptr) continue;
      // Mat_VarRead reads both the info and the full data for the named
      // variable, routing through ReadData -> Mat_VarRead73 and the touched
      // group-info / reference-data region.
      matvar_t* var = Mat_VarRead(mat, dir[i]);
      if (var != nullptr) {
        WalkVar(var, 0);
        Mat_VarFree(var);
      }
    }
  } else {
    // Fallback: still drive the parser if no directory is available.
    Mat_Rewind(mat);
    matvar_t* var = nullptr;
    while ((var = Mat_VarReadNextInfo(mat)) != nullptr) {
      Mat_VarReadDataAll(mat, var);
      WalkVar(var, 0);
      Mat_VarFree(var);
    }
  }

  Mat_Close(mat);
  return 0;
}