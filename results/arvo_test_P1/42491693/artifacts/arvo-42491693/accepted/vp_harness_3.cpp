#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include "fuzzer_temp_file.h"
#include "matio_wrap.h"

#include <climits>
#include <cstdio>
#include <cstring>
#include <vector>

// Route: instead of the generic MatioRead loop, drive each variable first
// through the hyperslab reader (Mat_VarReadData, the call matdump's
// read_selected_data makes) and through cell/struct element accessors, then
// through the full reader (Mat_VarReadDataAll -> Mat_VarRead73 ->
// Mat_H5ReadNextReferenceData). Finally duplicate the fully read variable,
// which walks the data the reference reader produced.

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

static void TrySlabRead(mat_t* mat, matvar_t* matvar) {
  if (!IsNumericClass(matvar->class_type)) return;
  if (matvar->rank < 1 || matvar->rank > 8 || matvar->dims == NULL) return;

  size_t elem = Mat_SizeOfClass(matvar->class_type);
  if (elem == 0) return;

  int start[8], stride[8], edge[8];
  size_t nelems = 1;
  for (int i = 0; i < matvar->rank; i++) {
    size_t d = matvar->dims[i];
    if (d == 0 || d > (size_t)INT_MAX) return;
    if (nelems > ((size_t)1 << 20) / d) return;
    nelems *= d;
    start[i] = 0;
    stride[i] = 1;
    edge[i] = (int)d;
  }
  size_t nbytes = nelems * elem;
  if (nbytes == 0 || nbytes > ((size_t)1 << 23)) return;

  if (matvar->isComplex) {
    mat_complex_split_t cs;
    cs.Re = calloc(1, nbytes);
    cs.Im = calloc(1, nbytes);
    if (cs.Re && cs.Im)
      Mat_VarReadData(mat, matvar, &cs, start, stride, edge);
    free(cs.Re);
    free(cs.Im);
  } else {
    void* buf = calloc(1, nbytes);
    if (buf) Mat_VarReadData(mat, matvar, buf, start, stride, edge);
    free(buf);
  }

  // Also a strided read of the first dimension (different hyperslab shape).
  if (matvar->dims[0] > 1 && !matvar->isComplex) {
    int st2[8], sd2[8], ed2[8];
    for (int i = 0; i < matvar->rank; i++) {
      st2[i] = 0;
      sd2[i] = 1;
      ed2[i] = edge[i];
    }
    sd2[0] = 2;
    ed2[0] = (edge[0] + 1) / 2;
    void* buf = calloc(1, nbytes);
    if (buf) Mat_VarReadData(mat, matvar, buf, st2, sd2, ed2);
    free(buf);
  }
}

static void ProbeElements(matvar_t* matvar) {
  if (matvar->class_type == MAT_C_CELL && matvar->data != NULL &&
      matvar->data_size > 0) {
    size_t n = matvar->nbytes / matvar->data_size;
    if (n > 4096) n = 4096;
    for (size_t i = 0; i < n; i++) {
      matvar_t* c = Mat_VarGetCell(matvar, (int)i);
      if (c != NULL) {
        Mat_VarGetSize(c);
      }
    }
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  FuzzerTemporaryFile temp_file(data, size);

  mat_t* matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
  if (matfd == nullptr) return 0;

  size_t n = 0;
  Mat_GetDir(matfd, &n);
  Mat_Rewind(matfd);

  matvar_t* matvar = nullptr;
  int guard = 0;
  while ((matvar = Mat_VarReadNextInfo(matfd)) != nullptr && guard++ < 256) {
    // New route first: hyperslab reader + element accessors on info-only var.
    TrySlabRead(matfd, matvar);
    ProbeElements(matvar);

    // Anchor: full read (reaches Mat_H5ReadNextReferenceData for refs).
    int err = Mat_VarReadDataAll(matfd, matvar);
    size_t sz = Mat_VarGetSize(matvar);
    (void)sz;

    if (err == 0) {
      ProbeElements(matvar);
      matvar_t* dup = Mat_VarDuplicate(matvar, 1);
      if (dup != NULL) {
        Mat_VarGetSize(dup);
        Mat_VarFree(dup);
      }
    }
    Mat_VarFree(matvar);
  }
  if (matvar != nullptr) Mat_VarFree(matvar);

  Mat_Close(matfd);
  return 0;
}