#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <memory>
#include "codec_def.h"
#include "codec_app_def.h"
#include "codec_api.h"
#include "read_config.h"
#include "typedefs.h"
#include "measure_time.h"

#include <vector>

// Declared in the project's common CRT utility.
int32_t WelsSnprintf(char* pBuffer, int32_t iSizeOfBuffer,
                     const char* kpFormat, ...);

namespace {

class BitWriter {
 public:
  void Bit(unsigned value) {
    current_ = static_cast<uint8_t>((current_ << 1) | (value & 1));
    if (++count_ == 8) {
      bytes.push_back(current_);
      current_ = 0;
      count_ = 0;
    }
  }

  void Bits(uint32_t value, unsigned count) {
    while (count) Bit(value >> --count);
  }

  void Ue(uint32_t value) {
    const uint32_t code = value + 1;
    unsigned width = 0;
    for (uint32_t n = code; n; n >>= 1) ++width;
    for (unsigned i = 1; i < width; ++i) Bit(0);
    Bits(code, width);
  }

  void Se(int32_t value) {
    Ue(value <= 0 ? static_cast<uint32_t>(-2 * value)
                  : static_cast<uint32_t>(2 * value - 1));
  }

  void AlignZero() {
    while (count_) Bit(0);
  }

  void Byte(uint8_t value) {
    if (count_ == 0) {
      bytes.push_back(value);
    } else {
      Bits(value, 8);
    }
  }

  void TrailingBits() {
    Bit(1);
    AlignZero();
  }

  std::vector<uint8_t> bytes;

 private:
  uint8_t current_ = 0;
  unsigned count_ = 0;
};

void AppendNal(std::vector<uint8_t>& stream, uint8_t header,
               const std::vector<uint8_t>& rbsp) {
  stream.push_back(0);
  stream.push_back(0);
  stream.push_back(0);
  stream.push_back(1);
  stream.push_back(header);

  unsigned zeros = 0;
  for (uint8_t byte : rbsp) {
    if (zeros >= 2 && byte <= 3) {
      stream.push_back(3);
      zeros = 0;
    }
    stream.push_back(byte);
    zeros = byte == 0 ? zeros + 1 : 0;
  }
}

void AppendSps(std::vector<uint8_t>& stream, uint32_t references) {
  BitWriter b;
  b.Bits(66, 8);  // Baseline profile.
  b.Bits(0, 8);
  b.Bits(30, 8);
  b.Ue(0);        // SPS id.
  b.Ue(0);        // Four-bit frame numbers.
  b.Ue(0);        // POC type 0.
  b.Ue(0);        // Four-bit POC LSB.
  b.Ue(references);
  b.Bit(0);       // No frame-number gaps.
  b.Ue(0);        // One macroblock wide.
  b.Ue(0);        // One macroblock high.
  b.Bit(1);       // Frame-only.
  b.Bit(1);       // Direct 8x8 inference.
  b.Bit(0);       // No crop.
  b.Bit(0);       // No VUI.
  b.TrailingBits();
  AppendNal(stream, 0x67, b.bytes);
}

void AppendPps(std::vector<uint8_t>& stream) {
  BitWriter b;
  b.Ue(0); b.Ue(0);  // PPS and SPS ids.
  b.Bit(0);          // CAVLC, not CABAC.
  b.Bit(0);          // No bottom-field POC.
  b.Ue(0);           // One slice group.
  b.Ue(1);           // Permit two active list-0 references.
  b.Ue(0);
  b.Bit(0);          // No weighted prediction.
  b.Bits(0, 2);
  b.Se(0); b.Se(0); b.Se(0);
  b.Bit(1);          // Deblocking-control fields present.
  b.Bit(0);
  b.Bit(0);          // No redundant-picture count.
  b.TrailingBits();
  AppendNal(stream, 0x68, b.bytes);
}

void AppendIdr(std::vector<uint8_t>& stream, const uint8_t* data,
               size_t size, const char sample[8], uint32_t idr_id) {
  BitWriter b;
  b.Ue(0); b.Ue(2); b.Ue(0);  // First MB, I slice, PPS 0.
  b.Bits(0, 4);               // frame_num.
  b.Ue(idr_id);
  b.Bits(0, 4);               // POC LSB.
  b.Bit(0); b.Bit(0);         // IDR reference marking.
  b.Se(0);                    // Slice QP delta.
  b.Ue(1);                    // Disable deblocking.
  b.Ue(25);                   // I_PCM macroblock.
  b.AlignZero();

  // The first samples pass through the project's formatting API; these
  // fuzz-controlled bytes become actual decoded picture data.
  for (unsigned i = 0; i < 384; ++i) {
    b.Byte(i < 8 ? static_cast<uint8_t>(sample[i])
                 : data[(i + 8) % size]);
  }
  b.TrailingBits();
  AppendNal(stream, 0x65, b.bytes);
}

void AppendP(std::vector<uint8_t>& stream, unsigned frame_num,
             unsigned poc, bool two_refs, uint32_t ref_index) {
  BitWriter b;
  b.Ue(0); b.Ue(0); b.Ue(0);  // First MB, P slice, PPS 0.
  b.Bits(frame_num & 15, 4);
  b.Bits(poc & 15, 4);
  b.Bit(1);                   // Override active reference count.
  b.Ue(two_refs ? 1 : 0);
  b.Bit(0);                   // No list-0 reordering.
  b.Bit(0);                   // No adaptive reference marking.
  b.Se(0);
  b.Ue(1);                   // Disable deblocking.

  b.Ue(0);                   // No skipped MBs.
  b.Ue(0);                   // Inter 16x16 MB: enter CAVLC P inter path.
  if (two_refs) b.Ue(ref_index);
  b.Se(0); b.Se(0);          // Motion-vector difference.
  b.Ue(0);                   // No coded residual.
  b.TrailingBits();
  AppendNal(stream, 0x41, b.bytes);
}

void InitializeDecoder(ISVCDecoder* decoder, SDecodingParam* params) {
  decoder->Initialize(params);
  int level = static_cast<int>(WELS_LOG_QUIET);
  decoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &level);
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 8 || size > 65536) return 0;

  ISVCDecoder* decoder = NULL;
  if (WelsCreateDecoder(&decoder) != 0 || decoder == NULL) return 0;

  SDecodingParam params = {0};
  params.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  params.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
  InitializeDecoder(decoder, &params);

  char sample[9] = {};
  if (WelsSnprintf(sample, sizeof(sample), "%c%c%c%c%c%c%c%c",
                   data[0], data[1], data[2], data[3],
                   data[4], data[5], data[6], data[7]) == 8) {
    std::vector<uint8_t> cavlc;
    AppendSps(cavlc, 4);
    AppendPps(cavlc);
    AppendIdr(cavlc, data, size, sample, data[8 % size]);
    AppendP(cavlc, 1, 2, false, 0);
    // Two decoded pictures make an inter-reference choice meaningful.
    // Exp-Golomb carries the entire byte range, including invalid indices.
    AppendP(cavlc, 2, 4, true, data[2]);
    AppendSps(cavlc, data[0]);  // Same dimensions, changed DPB target.
    AppendPps(cavlc);
    AppendIdr(cavlc, data, size, sample, data[9 % size]);
    AppendP(cavlc, 1, 2, true, data[3]);

    uint8_t* planes[3] = {NULL, NULL, NULL};
    SBufferInfo info = {};
    decoder->DecodeFrame2(cavlc.data(), static_cast<int>(cavlc.size()),
                          planes, &info);
    // Finish the delayed final access unit through CheckAndFinishLastPic.
    decoder->DecodeFrame2(NULL, 0, planes, &info);
  }

  // Reset the synthetic sequence so the recorded seed retains precisely the
  // reference harness's bytes-to-decoder mapping and decoder history.
  decoder->Uninitialize();
  InitializeDecoder(decoder, &params);

  std::unique_ptr<uint8_t[]> buffer(new uint8_t[size + 4]);
  memcpy(buffer.get(), data, size);
  const uint8_t terminator[4] = {0, 0, 0, 1};
  memcpy(buffer.get() + size, terminator, sizeof(terminator));

  uint8_t* planes[3] = {NULL, NULL, NULL};
  SBufferInfo info = {};
  size_t position = 0;
  while (position < size) {
    const size_t remaining = size - position;
    size_t length = 0;
    for (; length < remaining; ++length) {
      const uint8_t* p = buffer.get() + position + length;
      if (length > 0 && p[0] == 0 && p[1] == 0 &&
          (p[2] == 1 || (p[2] == 0 && p[3] == 1))) {
        break;
      }
    }
    if (length == 0) break;
    if (length >= 4) {
      decoder->DecodeFrameNoDelay(buffer.get() + position,
                                  static_cast<int>(length), planes, &info);
    }
    position += length;
  }

  int end_of_stream = 1;
  decoder->SetOption(DECODER_OPTION_END_OF_STREAM, &end_of_stream);
  decoder->Uninitialize();
  WelsDestroyDecoder(decoder);
  return 0;
}