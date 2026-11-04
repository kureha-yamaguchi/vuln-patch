#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include "fuzzer_temp_file.h"
#include "matio_wrap.h"

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

// Route: Mat_Open -> Mat_GetDir (collect names) -> Mat_VarReadInfo(name)
// (lookup by name rather than plain sequential iteration) -> walk the
// info-only struct/cell layout produced by Mat_H5ReadGroupInfo /
// Mat_H5ReadNextReferenceInfo -> Mat_VarReadDataAll -> walk the fields
// again through the public accessors.

static size_t SafeNumElems(const matvar_t *mv) {
  if (mv == nullptr || mv->dims == nullptr || mv->rank <= 0) return 0;
  size_t n = 1;
  for (int i = 0; i < mv->rank; ++i) {
    size_t d = mv->dims[i];
    if (d != 0 && n > (size_t)(1u << 20) / d) return (size_t)(1u << 20);
    n *= d;
  }
  return n;
}

static void WalkVar(matvar_t *mv, int depth) {
  if (mv == nullptr || depth > 4) return;
  (void)Mat_VarGetSize(mv);
  if (mv->data == nullptr) return;
  size_t nelems = SafeNumElems(mv);
  if (nelems > 64) nelems = 64;
  if (mv->class_type == MAT_C_STRUCT) {
    unsigned nfields = Mat_VarGetNumberOfFields(mv);
    if (nfields > 64) nfields = 64;
    for (size_t e = 0; e < nelems; ++e) {
      for (unsigned f = 0; f < nfields; ++f) {
        matvar_t *field = Mat_VarGetStructFieldByIndex(mv, f, e);
        if (field != nullptr) WalkVar(field, depth + 1);
      }
    }
  } else if (mv->class_type == MAT_C_CELL) {
    for (size_t e = 0; e < nelems; ++e) {
      matvar_t *cell = Mat_VarGetCell(mv, (int)e);
      if (cell != nullptr) WalkVar(cell, depth + 1);
    }
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  FuzzerTemporaryFile temp_file(data, size);

  mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
  if (matfd == nullptr) return 0;

  std::vector<std::string> names;
  size_t n = 0;
  char **dir = Mat_GetDir(matfd, &n);
  if (dir != nullptr) {
    for (size_t i = 0; i < n && i < 16; ++i) {
      if (dir[i] != nullptr) names.emplace_back(dir[i]);
    }
  }

  for (const std::string &name : names) {
    matvar_t *info = Mat_VarReadInfo(matfd, name.c_str());
    if (info == nullptr) continue;

    // Inspect the info-only layout (fields/cells filled by GroupInfo).
    if (info->class_type == MAT_C_STRUCT) {
      (void)Mat_VarGetNumberOfFields(info);
      WalkVar(info, 0);
    }

    // Now read the data for the variable obtained by name lookup.
    Mat_VarReadDataAll(matfd, info);
    WalkVar(info, 0);
    Mat_VarFree(info);
  }

  // Also the sequential pass, re-entering the same file after name lookups.
  Mat_Rewind(matfd);
  matvar_t *matvar = nullptr;
  int count = 0;
  while (count++ < 64 && (matvar = Mat_VarReadNextInfo(matfd)) != nullptr) {
    Mat_VarReadDataAll(matfd, matvar);
    WalkVar(matvar, 0);
    Mat_VarFree(matvar);
  }

  Mat_Close(matfd);
  return 0;
}