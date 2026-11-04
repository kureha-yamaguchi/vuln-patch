#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>
#include "fuzzer_temp_file.h"
#include "matio.h"

#include <cstdio>
#include <cstring>

static bool IsPlainNumericOrChar(const matvar_t *v) {
  if (v == nullptr) return false;
  if (v->isComplex) return false;
  switch (v->class_type) {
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
    case MAT_C_CHAR:
      return true;
    default:
      return false;
  }
}

// Probe struct layout through the name-based accessors (no data read yet).
static void ProbeStructByName(matvar_t *info) {
  if (info == nullptr || info->class_type != MAT_C_STRUCT) return;
  unsigned nfields = Mat_VarGetNumberOfFields(info);
  char *const *names = Mat_VarGetStructFieldnames(info);
  if (names == nullptr) return;
  for (unsigned i = 0; i < nfields && i < 64; ++i) {
    if (names[i] == nullptr) continue;
    matvar_t *f = Mat_VarGetStructField(info, (void *)names[i], MAT_BY_NAME, 0);
    if (f != nullptr) {
      (void)Mat_VarGetSize(f);
    }
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  FuzzerTemporaryFile temp_file(data, size);

  mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
  if (matfd == nullptr) {
    return 0;
  }

  enum mat_ft ver = Mat_GetVersion(matfd);
  (void)ver;

  // Collect variable names from the info-only pass, probing structs by name.
  std::vector<std::string> names;
  matvar_t *info = nullptr;
  int guard = 0;
  while ((info = Mat_VarReadNextInfo(matfd)) != nullptr && guard < 256) {
    ++guard;
    ProbeStructByName(info);
    if (info->name != nullptr) names.push_back(std::string(info->name));
    Mat_VarFree(info);
  }

  // Name-addressed full reads: Mat_VarRead -> ReadData -> Mat_VarRead73.
  for (const std::string &nm : names) {
    matvar_t *var = Mat_VarRead(matfd, nm.c_str());
    if (var == nullptr) continue;

    // Struct: walk fields by name after the read.
    if (var->class_type == MAT_C_STRUCT) {
      ProbeStructByName(var);
    }

    // Metamorphic: a deep duplicate must carry identical bytes.
    if (IsPlainNumericOrChar(var) && var->data != nullptr && var->nbytes > 0) {
      matvar_t *dup = Mat_VarDuplicate(var, 1);
      if (dup != nullptr) {
        if (dup->nbytes != var->nbytes) {
          fprintf(stderr, "[oracle:dup-nbytes] %zu vs %zu\n",
                  (size_t)dup->nbytes, (size_t)var->nbytes);
          std::abort();
        }
        if (dup->data != nullptr &&
            memcmp(dup->data, var->data, var->nbytes) != 0) {
          fprintf(stderr, "[oracle:dup-data] duplicated data differs\n");
          std::abort();
        }
        Mat_VarFree(dup);
      }
    }

    (void)Mat_VarGetSize(var);
    Mat_VarFree(var);
  }

  Mat_Close(matfd);
  return 0;
}