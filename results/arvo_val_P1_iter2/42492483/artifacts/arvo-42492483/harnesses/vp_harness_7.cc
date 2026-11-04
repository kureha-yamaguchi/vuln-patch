#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>
#include "fuzzer_temp_file.h"
#include "matio.h"

#include <cstdio>
#include <cstring>

static bool IsNumericClass(int c) {
  switch (c) {
    case MAT_C_DOUBLE:
    case MAT_C_SINGLE:
    case MAT_C_INT64:
    case MAT_C_UINT64:
    case MAT_C_INT32:
    case MAT_C_UINT32:
    case MAT_C_INT16:
    case MAT_C_UINT16:
    case MAT_C_INT8:
    case MAT_C_UINT8:
      return true;
    default:
      return false;
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  FuzzerTemporaryFile temp_file(data, size);

  mat_t* matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
  if (matfd == nullptr) {
    return 0;
  }

  // New route: query file-level metadata first.
  enum mat_ft ver = Mat_GetVersion(matfd);
  const char* fname = Mat_GetFilename(matfd);
  (void)fname;

  // Collect variable names via the directory listing, then read each
  // variable by name (Mat_VarReadInfo -> Mat_VarRead -> ReadData ->
  // Mat_VarRead73 for v7.3 files).
  size_t n = 0;
  char** dir = Mat_GetDir(matfd, &n);
  std::vector<std::string> names;
  if (dir != nullptr) {
    for (size_t i = 0; i < n && i < 256; ++i) {
      if (dir[i] != nullptr) names.emplace_back(dir[i]);
    }
  }
  Mat_Rewind(matfd);

  for (const std::string& nm : names) {
    // Inspect the header-only info and duplicate it before touching data.
    matvar_t* info = Mat_VarReadInfo(matfd, nm.c_str());
    if (info != nullptr) {
      size_t esz = Mat_SizeOf(info->data_type);
      (void)esz;
      Mat_VarFree(info);
    }

    matvar_t* var = Mat_VarRead(matfd, nm.c_str());
    if (var == nullptr) continue;

    // Oracle 1: for numeric classes in a v7.3 file with loaded data,
    // nbytes must equal prod(dims) * sizeof(class).
    if (ver == MAT_FT_MAT73 && IsNumericClass(var->class_type) &&
        var->data != nullptr && var->dims != nullptr && var->rank > 0) {
      size_t nelems = 1;
      bool ovf = false;
      for (int r = 0; r < var->rank; ++r) {
        size_t d = var->dims[r];
        if (d != 0 && nelems > ((size_t)-1) / d) { ovf = true; break; }
        nelems *= d;
      }
      size_t csz = Mat_SizeOfClass(var->class_type);
      if (!ovf && csz != 0 && nelems <= ((size_t)-1) / csz) {
        if (var->nbytes != nelems * csz) {
          fprintf(stderr,
                  "[oracle:nbytes-mismatch] nbytes=%zu expected=%zu\n",
                  var->nbytes, nelems * csz);
          std::abort();
        }
      }
    }

    // Oracle 2: a deep duplicate must carry identical byte payloads.
    if (IsNumericClass(var->class_type) && !var->isComplex) {
      matvar_t* dup = Mat_VarDuplicate(var, 1);
      if (dup != nullptr) {
        if (dup->nbytes != var->nbytes) {
          fprintf(stderr, "[oracle:dup-nbytes] %zu vs %zu\n", dup->nbytes,
                  var->nbytes);
          std::abort();
        }
        if (dup->data != nullptr && var->data != nullptr && var->nbytes > 0 &&
            memcmp(dup->data, var->data, var->nbytes) != 0) {
          fprintf(stderr, "[oracle:dup-data] duplicated data differs\n");
          std::abort();
        }
        Mat_VarFree(dup);
      }
    }

    Mat_VarGetSize(var);
    Mat_VarFree(var);
  }

  Mat_Close(matfd);
  return 0;
}