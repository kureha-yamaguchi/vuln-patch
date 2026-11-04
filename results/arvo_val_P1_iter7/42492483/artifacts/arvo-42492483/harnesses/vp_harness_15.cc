#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>
#include "fuzzer_temp_file.h"
#include "matio.h"

#include <cstring>

// H4 sibling probe: MAT4 (level 4) reader, route Mat_Open -> Mat_VarReadNext
// -> ReadData -> Mat_VarRead4. The fuzzer controls the Fmatrix header fields
// (type/mrows/ncols/imagf) while the backing data payload is whatever
// remains of the input, so declared dims and the real data stream disagree.

static void PutI32(std::vector<uint8_t> &buf, int32_t v) {
  uint8_t b[4];
  std::memcpy(b, &v, 4);  // little-endian host (x86_64), matches M=0
  buf.insert(buf.end(), b, b + 4);
}

static int32_t GetI32(const uint8_t *p) {
  int32_t v;
  std::memcpy(&v, p, 4);
  return v;
}

static void DrainNext(mat_t *matfd) {
  matvar_t *matvar = nullptr;
  int iter = 0;
  while (iter++ < 32 && (matvar = Mat_VarReadNext(matfd)) != nullptr) {
    Mat_VarGetSize(matvar);
    Mat_VarFree(matvar);
  }
}

static void RunMat4Variant(const uint8_t *data, size_t size) {
  if (size < 9) return;
  const uint8_t sel = data[0];
  int32_t mrows = GetI32(data + 1);
  int32_t ncols = GetI32(data + 5);
  const uint8_t *payload = data + 9;
  size_t payload_len = size - 9;

  // type = M*1000 + O*100 + P*10 + T, M=0 (little endian), O=0.
  int P = sel % 6;            // double, single, int32, int16, uint16, uint8
  int T = (sel >> 3) % 3;     // full, text, sparse
  int32_t imagf = (sel >> 5) & 1;
  int32_t type = P * 10 + T;
  if (sel & 0x80) {
    // Occasionally let a raw fuzz-chosen type value through.
    type = (int32_t)(((uint32_t)sel & 0x3f) * 7);
  }

  // Avoid allocation-size aborts from the harness itself on a correct build:
  // allow inputs whose element count overflows size_t (library must reject),
  // otherwise bound the allocation the library would perform.
  size_t d0 = (size_t)(intptr_t)mrows;  // mimics int -> size_t conversion
  size_t d1 = (size_t)(intptr_t)ncols;
  size_t prod = 0;
  bool overflow = __builtin_mul_overflow(d0, d1, &prod);
  if (!overflow) {
    if (prod > ((size_t)1 << 22)) return;
  }

  std::vector<uint8_t> buf;
  buf.reserve(20 + 2 + payload_len);
  PutI32(buf, type);
  PutI32(buf, mrows);
  PutI32(buf, ncols);
  PutI32(buf, imagf);
  PutI32(buf,
          (int32_t)2);          // namelen (includes NUL): name "x\0"
  buf.push_back('x');
  buf.push_back(0);
  // Data payload: short/mismatched relative to declared mrows*ncols.
  buf.insert(buf.end(), payload, payload + payload_len);

  FuzzerTemporaryFile temp_file(buf.data(), buf.size());
  mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
  if (matfd == nullptr) return;

  // Route through Mat_VarReadNext -> ReadData -> Mat_VarRead4.
  DrainNext(matfd);
  Mat_Close(matfd);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Anchor: keep the reference harness's bytes-to-API mapping so the recorded
  // PoC (a MAT 7.3 / HDF5 file) still drives the original region directly.
  {
    FuzzerTemporaryFile temp_file(data, size);
    mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (matfd != nullptr) {
      size_t n = 0;
      Mat_GetDir(matfd, &n);
      Mat_Rewind(matfd);

      matvar_t *matvar = nullptr;
      int iter = 0;
      while (iter++ < 64 &&
             (matvar = Mat_VarReadNextInfo(matfd)) != nullptr) {
        Mat_VarReadDataAll(matfd, matvar);
        Mat_VarGetSize(matvar);
        Mat_VarFree(matvar);
      }
      Mat_Close(matfd);
    }
  }

  // Explore: build a MAT4 container from the same bytes so mutations of the
  // PoC drive the parallel Mat_VarRead4 site with attacker-controlled dims.
  RunMat4Variant(data, size);

  return 0;
}