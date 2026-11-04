#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include "fuzzer_temp_file.h"
#include "matio_wrap.h"

#include <cstring>
#include <vector>

// H6: MAT5 sibling of the MAT73 child-pointer assumption.
// Route: Mat_Open (MAT5 container built here) -> Mat_VarReadNextInfo
//        -> Mat_VarReadDataLinear -> Mat_VarReadDataLinear5
// The fuzzer owns the matrix element bytes (tag/flags/dims/name/data) and the
// start/stride/edge triple fed to the linear reader.

static void put32(std::vector<uint8_t> &v, uint32_t x, bool be) {
  if (be) {
    v.push_back((uint8_t)(x >> 24)); v.push_back((uint8_t)(x >> 16));
    v.push_back((uint8_t)(x >> 8));  v.push_back((uint8_t)x);
  } else {
    v.push_back((uint8_t)x);         v.push_back((uint8_t)(x >> 8));
    v.push_back((uint8_t)(x >> 16)); v.push_back((uint8_t)(x >> 24));
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  // flag(1) start(4) stride(4) edge(2)
  if (size < 11) return 0;
  uint8_t flag = data[0];
  int32_t start, stride;
  int16_t edge;
  memcpy(&start, data + 1, 4);
  memcpy(&stride, data + 5, 4);
  memcpy(&edge, data + 9, 2);
  const uint8_t *payload = data + 11;
  size_t plen = size - 11;

  bool be = (flag & 1) != 0;  // file written big-endian => library byteswaps

  std::vector<uint8_t> file;
  file.reserve(128 + 8 + plen);
  // 116-byte descriptive text
  char text[116];
  memset(text, ' ', sizeof(text));
  const char *hdr = "MATLAB 5.0 MAT-file, Platform: fuzz, Created on: fuzz";
  memcpy(text, hdr, strlen(hdr));
  file.insert(file.end(), (uint8_t*)text, (uint8_t*)text + 116);
  // 8-byte subsystem offset
  for (int i = 0; i < 8; i++) file.push_back(0);
  // version 0x0100 + endian indicator
  if (be) {
    file.push_back(0x01); file.push_back(0x00);
    file.push_back('M'); file.push_back('I');
  } else {
    file.push_back(0x00); file.push_back(0x01);
    file.push_back('I'); file.push_back('M');
  }
  if (flag & 2) {
    // wrap payload in an miMATRIX (14) or miCOMPRESSED (15) element tag
    put32(file, (flag & 4) ? 15u : 14u, be);
    put32(file, (uint32_t)plen, be);
  }
  file.insert(file.end(), payload, payload + plen);

  FuzzerTemporaryFile temp_file(file.data(), file.size());

  mat_t *mat = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
  if (mat == nullptr) return 0;

  // Output buffers sized for |edge| elements of the widest class (8 bytes).
  size_t n = (size_t)(edge < 0 ? -(int)edge : (int)edge) + 1;
  size_t bytes = n * 16;
  void *re = calloc(1, bytes);
  void *im = calloc(1, bytes);
  if (re == nullptr || im == nullptr) {
    free(re); free(im);
    Mat_Close(mat);
    return 0;
  }
  mat_complex_split_t split;
  split.Re = re;
  split.Im = im;

  matvar_t *matvar = nullptr;
  int count = 0;
  while (count < 16 && (matvar = Mat_VarReadNextInfo(mat)) != nullptr) {
    count++;
    void *out = matvar->isComplex ? (void*)&split : re;
    Mat_VarReadDataLinear(mat, matvar, out, (int)start, (int)stride, (int)edge);
    // second pass with a derived stride/start to exercise re-seek/re-inflate
    if (flag & 8)
      Mat_VarReadDataLinear(mat, matvar, out, 0, 1, (int)edge);
    Mat_VarGetSize(matvar);
    Mat_VarFree(matvar);
  }

  free(re);
  free(im);
  Mat_Close(mat);
  return 0;
}