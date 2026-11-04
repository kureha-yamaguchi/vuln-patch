#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>
#include "fuzzer_temp_file.h"
#include "matio.h"

#include <climits>
#include <cstdio>
#include <cstring>

// Route: Mat_GetDir names -> Mat_VarReadInfo(name) -> Mat_VarReadData (hyperslab
// read) / Mat_VarReadDataLinear. Both end in H5Dread on the HDF5 dataset. The
// layout-vs-dataspace size mismatch is the root cause, so this hits the same
// gather/memcpy path through the partial-read entry points rather than the
// whole-variable read. Then the reference loop runs as the anchor.

static bool IsNumericClass(int c) {
  switch (c) {
    case MAT_C_DOUBLE: case MAT_C_SINGLE:
    case MAT_C_INT64: case MAT_C_UINT64:
    case MAT_C_INT32: case MAT_C_UINT32:
    case MAT_C_INT16: case MAT_C_UINT16:
    case MAT_C_INT8: case MAT_C_UINT8:
      return true;
    default:
      return false;
  }
}

static void ProbePartialReads(mat_t* matfd, matvar_t* mv) {
  if (mv == nullptr) return;
  if (!IsNumericClass(mv->class_type)) return;
  if (mv->rank <= 0 || mv->rank > 32 || mv->dims == nullptr) return;

  size_t esz = Mat_SizeOfClass(mv->class_type);
  if (esz == 0) return;

  std::vector<int> start(mv->rank, 0), stride(mv->rank, 1), edge(mv->rank, 0);
  size_t nelems = 1;
  for (int i = 0; i < mv->rank; ++i) {
    size_t d = mv->dims[i];
    if (d == 0 || d > (size_t)INT_MAX) return;
    edge[i] = (int)d;
    if (nelems > ((size_t)1 << 24) / d) return;
    nelems *= d;
  }
  size_t nbytes = nelems * esz;
  if (nbytes == 0 || nbytes > ((size_t)1 << 26)) return;

  if (!mv->isComplex) {
    void* buf = calloc(1, nbytes);
    if (buf) {
      Mat_VarReadData(matfd, mv, buf, start.data(), stride.data(), edge.data());
      if (nelems <= (size_t)INT_MAX) {
        memset(buf, 0, nbytes);
        Mat_VarReadDataLinear(matfd, mv, buf, 0, 1, (int)nelems);
      }
      free(buf);
    }
  } else {
    mat_complex_split_t cs;
    cs.Re = calloc(1, nbytes);
    cs.Im = calloc(1, nbytes);
    if (cs.Re && cs.Im) {
      Mat_VarReadData(matfd, mv, &cs, start.data(), stride.data(), edge.data());
      if (nelems <= (size_t)INT_MAX) {
        Mat_VarReadDataLinear(matfd, mv, &cs, 0, 1, (int)nelems);
      }
    }
    free(cs.Re);
    free(cs.Im);
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  FuzzerTemporaryFile temp_file(data, size);

  mat_t* matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
  if (matfd == nullptr) {
    return 0;
  }

  // New route: look up variables by name and do partial (hyperslab/linear) reads.
  size_t n = 0;
  char** dir = Mat_GetDir(matfd, &n);
  std::vector<std::string> names;
  if (dir != nullptr && n < 4096) {
    for (size_t i = 0; i < n; ++i) {
      if (dir[i] != nullptr) names.push_back(dir[i]);
    }
  }

  for (const std::string& name : names) {
    matvar_t* mv = Mat_VarReadInfo(matfd, name.c_str());
    if (mv != nullptr) {
      ProbePartialReads(matfd, mv);
      Mat_VarFree(mv);
    }
  }

  // Anchor: same generic traversal as the reference harness.
  Mat_Rewind(matfd);
  matvar_t* matvar = nullptr;
  while ((matvar = Mat_VarReadNextInfo(matfd)) != nullptr) {
    ProbePartialReads(matfd, matvar);
    Mat_VarReadDataAll(matfd, matvar);
    Mat_VarGetSize(matvar);
    Mat_VarFree(matvar);
  }

  Mat_Close(matfd);
  return 0;
}