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

// Drive partial (hyperslab / linear) reads on a variable obtained via
// Mat_VarReadInfo. This enters the HDF5 read path through
// Mat_VarReadData / Mat_VarReadDataLinear instead of ReadData.
static void ProbePartialReads(mat_t* matfd, matvar_t* info) {
  if (info == nullptr) return;
  if (!IsNumericClass(info->class_type) || info->isComplex) return;
  if (info->rank <= 0 || info->rank > 32 || info->dims == nullptr) return;

  size_t esz = Mat_SizeOfClass(info->class_type);
  if (esz == 0) return;

  const size_t kCap = 1u << 20;
  std::vector<int> start(info->rank, 0), stride(info->rank, 1),
      edge(info->rank, 1);
  size_t total = 1;
  size_t nelems = 1;
  for (int i = 0; i < info->rank; ++i) {
    size_t d = info->dims[i];
    if (d == 0) return;
    if (nelems > kCap * 16) nelems = kCap * 16;
    else nelems *= d;
    size_t e = d;
    if (e > 0x7fffffff) e = 0x7fffffff;
    if (total * e > kCap) e = 1;
    edge[i] = (int)e;
    total *= e;
  }
  if (total == 0 || total > kCap) return;

  std::vector<unsigned char> buf(total * esz + 16, 0);
  Mat_VarReadData(matfd, info, buf.data(), start.data(), stride.data(),
                  edge.data());

  // Linear read of the first elements.
  size_t lin = nelems < kCap ? nelems : kCap;
  if (lin > 0) {
    std::vector<unsigned char> lbuf(lin * esz + 16, 0);
    Mat_VarReadDataLinear(matfd, info, lbuf.data(), 0, 1, (int)lin);
  }

  // Strided hyperslab over the same variable.
  if (total > 1) {
    std::vector<int> stride2(info->rank, 1), edge2(info->rank, 1);
    size_t t2 = 1;
    for (int i = 0; i < info->rank; ++i) {
      if (info->dims[i] >= 2) {
        stride2[i] = 2;
        size_t e = (info->dims[i] + 1) / 2;
        if (t2 * e > kCap || e > 0x7fffffff) e = 1;
        edge2[i] = (int)e;
        t2 *= e;
      }
    }
    std::vector<unsigned char> sbuf(t2 * esz + 16, 0);
    Mat_VarReadData(matfd, info, sbuf.data(), start.data(), stride2.data(),
                    edge2.data());
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  FuzzerTemporaryFile temp_file(data, size);

  mat_t* matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
  if (matfd == nullptr) {
    return 0;
  }

  // Collect variable names (copy them; the directory is library-owned).
  std::vector<std::string> names;
  size_t n = 0;
  char** dir = Mat_GetDir(matfd, &n);
  if (dir != nullptr) {
    for (size_t i = 0; i < n && i < 256; ++i) {
      if (dir[i] != nullptr) names.emplace_back(dir[i]);
    }
  }
  Mat_Rewind(matfd);
  if (names.empty()) {
    matvar_t* mv = nullptr;
    size_t cnt = 0;
    while (cnt < 256 && (mv = Mat_VarReadNextInfo(matfd)) != nullptr) {
      if (mv->name != nullptr) names.emplace_back(mv->name);
      Mat_VarFree(mv);
      ++cnt;
    }
    Mat_Rewind(matfd);
  }

  // New route: look up by name, then partial reads through HDF5 hyperslabs.
  for (const std::string& name : names) {
    matvar_t* info = Mat_VarReadInfo(matfd, name.c_str());
    if (info != nullptr) {
      ProbePartialReads(matfd, info);
      Mat_VarGetSize(info);
      Mat_VarFree(info);
    }
    Mat_Rewind(matfd);
  }

  // Anchor: full read by name (reaches ReadData -> Mat_VarRead73).
  for (const std::string& name : names) {
    matvar_t* full = Mat_VarRead(matfd, name.c_str());
    if (full != nullptr) {
      Mat_VarGetSize(full);
      Mat_VarFree(full);
    }
    Mat_Rewind(matfd);
  }

  Mat_Close(matfd);
  return 0;
}