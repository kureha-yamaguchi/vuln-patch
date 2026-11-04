#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>
#include "fuzzer_temp_file.h"
#include "matio.h"

#include <cstring>

namespace {

void PutU32(std::vector<uint8_t>& v, uint32_t x) {
  v.push_back(static_cast<uint8_t>(x & 0xff));
  v.push_back(static_cast<uint8_t>((x >> 8) & 0xff));
  v.push_back(static_cast<uint8_t>((x >> 16) & 0xff));
  v.push_back(static_cast<uint8_t>((x >> 24) & 0xff));
}

uint32_t GetU32(const uint8_t* p) {
  return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
         (static_cast<uint32_t>(p[2]) << 16) |
         (static_cast<uint32_t>(p[3]) << 24);
}

void Pad8(std::vector<uint8_t>& v) {
  while (v.size() % 8 != 0) v.push_back(0);
}

}  // namespace

// H3: Mat_VarRead5 — classic MAT5 binary reader.
//
// We synthesise a MAT5 container in-memory (fixed 128-byte header with version
// 0x0100 and endian magic "IM"), then splice fuzzer-controlled dimensions and
// a fuzzer-controlled numeric-element length into a single matrix element.
// Mat_Open parses the header, Mat_VarReadNextInfo parses the element metadata
// (dims -> SafeMulDims -> nelems), and Mat_VarReadDataAll drives
// Mat_VarRead5 -> ReadData which reads from the backing stream into a buffer
// sized from the declared dims. When the declared dims disagree with the
// actual element payload length, the same "trust dims/nbytes" assumption that
// crashed the HDF5 path is exercised on the MAT5 file-read path.
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  // Need a few controlling fields plus a payload.
  if (size < 16) return 0;

  // Carve controlling fields from the first bytes. Give the fuzzer the full
  // range for dims and the payload tag length (do not clamp to safe values).
  uint32_t dim0 = GetU32(data + 0);
  uint32_t dim1 = GetU32(data + 4);
  uint32_t declared_data_len = GetU32(data + 8);
  uint8_t class_sel = data[12];
  uint8_t dtype_sel = data[13];

  const uint8_t* payload = data + 14;
  size_t payload_len = size - 14;

  // Build the MAT5 file.
  std::vector<uint8_t> f;
  f.reserve(256 + payload_len);

  // --- 128-byte header ---
  // Descriptive text (116 bytes), then 8 bytes subsys offset, then version(2)
  // + endian indicator(2).
  const char* descr = "MATLAB 5.0 MAT-file, fuzz H3";
  for (int i = 0; i < 116; i++) {
    f.push_back(i < static_cast<int>(strlen(descr))
                    ? static_cast<uint8_t>(descr[i])
                    : static_cast<uint8_t>(' '));
  }
  // subsys data offset (8 bytes) - zero/unused
  for (int i = 0; i < 8; i++) f.push_back(0);
  // version 0x0100 (stored little-endian here since endian magic is "IM")
  f.push_back(0x00);
  f.push_back(0x01);
  // endian indicator: 'I','M' => little-endian reader
  f.push_back('I');
  f.push_back('M');
  // header is now 128 bytes.

  // --- one matrix element ---
  // matio enum matio_classes: MAT_C_DOUBLE=6 ... MAT_C_UINT8=16, etc.
  // Choose a numeric class so Mat_VarRead5 takes the numeric read path.
  static const uint8_t numeric_classes[] = {6, 7, 8, 9, 10, 11, 12, 13, 14, 15};
  uint8_t class_type =
      numeric_classes[class_sel % (sizeof(numeric_classes))];

  // matio enum matio_types for the data element tag.
  static const uint8_t data_types[] = {1, 2, 3, 4, 5, 6, 7, 9, 12, 13};
  uint8_t data_type = data_types[dtype_sel % (sizeof(data_types))];

  // Build sub-elements of the miMATRIX.
  std::vector<uint8_t> body;

  // Array flags sub-element: type miUINT32(6), 8 bytes.
  PutU32(body, 6);   // miUINT32
  PutU32(body, 8);   // 8 bytes
  // flags word: low byte = class
  PutU32(body, static_cast<uint32_t>(class_type));
  PutU32(body, 0);   // undefined / nzmax

  // Dimensions array sub-element: type miINT32(5), 2 dims.
  PutU32(body, 5);   // miINT32
  PutU32(body, 8);   // 2 * 4 bytes
  PutU32(body, dim0);
  PutU32(body, dim1);

  // Array name sub-element: type miINT8(1), length 0 (packed empty).
  PutU32(body, 1);   // miINT8
  PutU32(body, 0);   // zero-length name
  Pad8(body);

  // Real data sub-element: type = data_type, length = declared_data_len
  // (fuzzer controlled, intentionally may mismatch actual payload).
  PutU32(body, static_cast<uint32_t>(data_type));
  PutU32(body, declared_data_len);
  // Append the actual payload bytes available.
  for (size_t i = 0; i < payload_len; i++) body.push_back(payload[i]);
  Pad8(body);

  // Wrap in a miMATRIX tag (type 14).
  PutU32(f, 14);  // miMATRIX
  PutU32(f, static_cast<uint32_t>(body.size()));
  f.insert(f.end(), body.begin(), body.end());

  // Write to a temp file and drive the real API.
  FuzzerTemporaryFile temp_file(f.data(), f.size());

  mat_t* matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
  if (matfd == nullptr) return 0;

  matvar_t* matvar = nullptr;
  while ((matvar = Mat_VarReadNextInfo(matfd)) != nullptr) {
    // This drives Mat_VarRead5 -> ReadData, the MAT5 sibling of the crash path.
    Mat_VarReadDataAll(matfd, matvar);
    Mat_VarGetSize(matvar);
    Mat_VarFree(matvar);
  }

  Mat_Close(matfd);
  return 0;
}