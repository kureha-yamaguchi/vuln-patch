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

namespace {

class Bits {
 public:
  void Bit(unsigned value) {
    if (used_ == 0) bytes_.push_back(0);
    bytes_.back() |= static_cast<uint8_t>((value & 1u) << (7 - used_));
    used_ = (used_ + 1) & 7;
  }

  void Fixed(unsigned value, unsigned width) {
    for (unsigned i = width; i != 0; --i) Bit(value >> (i - 1));
  }

  void Ue(unsigned value) {
    unsigned code = value + 1;
    unsigned width = 0;
    for (unsigned n = code; n != 0; n >>= 1) ++width;
    for (unsigned i = 1; i < width; ++i) Bit(0);
    Fixed(code, width);
  }

  void Se(int value) {
    Ue(value <= 0 ? static_cast<unsigned>(-2 * value)
                  : static_cast<unsigned>(2 * value - 1));
  }

  void AlignZero() {
    while (used_ != 0) Bit(0);
  }

  void Byte(uint8_t value) {
    if (used_ == 0) bytes_.push_back(value);
    else Fixed(value, 8);
  }

  void Trailing() {
    Bit(1);
    AlignZero();
  }

  const std::vector<uint8_t>& Bytes() const { return bytes_; }

 private:
  std::vector<uint8_t> bytes_;
  unsigned used_ = 0;
};

void Nal(std::vector<uint8_t>& out, uint8_t header, const Bits& bits) {
  out.push_back(0);
  out.push_back(0);
  out.push_back(0);
  out.push_back(1);
  out.push_back(header);

  unsigned zeros = 0;
  for (uint8_t byte : bits.Bytes()) {
    if (zeros >= 2 && byte <= 3) {
      out.push_back(3);
      zeros = 0;
    }
    out.push_back(byte);
    zeros = byte == 0 ? zeros + 1 : 0;
  }
}

void Sps(std::vector<uint8_t>& out, unsigned id, unsigned refs) {
  Bits b;
  b.Fixed(66, 8);  // Baseline profile.
  b.Fixed(0, 8);
  b.Fixed(30, 8);
  b.Ue(id);
  b.Ue(4);         // Eight-bit frame_num.
  b.Ue(2);         // No picture-order-count fields in slice headers.
  b.Ue(refs);
  b.Bit(1);        // Allow frame-number gaps.
  b.Ue(0);         // One macroblock wide.
  b.Ue(0);         // One macroblock high.
  b.Bit(1);        // Frame-only coding.
  b.Bit(1);        // direct_8x8_inference_flag.
  b.Bit(0);        // No cropping.
  b.Bit(0);        // No VUI.
  b.Trailing();
  Nal(out, 0x67, b);
}

void Pps(std::vector<uint8_t>& out, unsigned id) {
  Bits b;
  b.Ue(id);
  b.Ue(id);
  b.Bit(0);        // CAVLC, not CABAC.
  b.Bit(0);
  b.Ue(0);         // One slice group.
  b.Ue(0);         // Default one active L0 reference.
  b.Ue(0);
  b.Bit(0);        // No weighted prediction.
  b.Fixed(0, 2);
  b.Se(0);
  b.Se(0);
  b.Se(0);
  b.Bit(0);        // No deblocking-filter fields in slice headers.
  b.Bit(0);
  b.Bit(0);
  b.Trailing();
  Nal(out, 0x68, b);
}

void Idr(std::vector<uint8_t>& out, unsigned pps) {
  Bits b;
  b.Ue(0);         // first_mb_in_slice.
  b.Ue(2);         // I slice.
  b.Ue(pps);
  b.Fixed(0, 8);
  b.Ue(0);         // idr_pic_id.
  b.Bit(0);
  b.Bit(0);        // IDR reference marking.
  b.Se(0);         // slice_qp_delta.
  b.Ue(25);        // I_PCM macroblock.
  b.AlignZero();
  for (unsigned i = 0; i < 384; ++i) b.Byte(0x80);
  b.Trailing();
  Nal(out, 0x65, b);
}

void InterP(std::vector<uint8_t>& out, unsigned pps, uint8_t frame_num,
            unsigned active_minus_one, uint8_t ref_index,
            int motion_x, int motion_y) {
  Bits b;
  b.Ue(0);         // first_mb_in_slice.
  b.Ue(0);         // P slice.
  b.Ue(pps);
  b.Fixed(frame_num, 8);
  b.Bit(1);        // Override the active L0 reference count.
  b.Ue(active_minus_one);
  b.Bit(0);        // No reference-list reordering.
  b.Bit(0);        // No adaptive reference marking.
  b.Se(0);         // slice_qp_delta.

  b.Ue(0);         // No skipped macroblocks: enter the inter-MB parser.
  b.Ue(0);         // P_L0_16x16.
  if (active_minus_one != 0) {
    // Truncated-unary ref_idx_l0. Do not constrain the fuzzed index to the
    // advertised reference count; malformed choices are part of the test.
    for (unsigned i = 0; i < ref_index; ++i) b.Bit(1);
    b.Bit(0);
  }
  b.Se(motion_x);
  b.Se(motion_y);
  b.Ue(0);         // coded_block_pattern: no residual.
  b.Trailing();
  Nal(out, 0x41, b);
}

void Submit(ISVCDecoder* decoder, const std::vector<uint8_t>& nal) {
  uint8_t* planes[3] = {NULL, NULL, NULL};
  SBufferInfo info;
  memset(&info, 0, sizeof(info));
  decoder->DecodeFrameNoDelay(nal.data(), static_cast<int>(nal.size()),
                              planes, &info);
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 5 || size > 65536) return 0;

  // These bytes retain their full ranges as an SPS reference count, a
  // reference index, and an eight-bit frame number, respectively.
  const unsigned new_refs = data[2];
  const unsigned active_minus_one = data[2];
  const uint8_t ref_index = data[1];
  const uint8_t later_frame_num = static_cast<uint8_t>(2u + data[0]);

  ISVCDecoder* decoder = NULL;
  WelsCreateDecoder(&decoder);
  if (decoder == NULL) return 0;

  SDecodingParam param = {0};
  param.eEcActiveIdc = ERROR_CON_DISABLE;
  param.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
  decoder->Initialize(&param);
  int level = static_cast<int>(WELS_LOG_QUIET);
  decoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &level);

  // First exercise actual CAVLC inter-MB decoding across a same-resolution
  // reference-count change. Keep each picture submission separate so decoded
  // pictures can populate the DPB before the next access unit.
  std::vector<uint8_t> nal;
  Sps(nal, 0, 4);
  Pps(nal, 0);
  Submit(decoder, nal);

  nal.clear();
  Idr(nal, 0);
  Submit(decoder, nal);
  nal.clear();
  InterP(nal, 0, 1, 0, 0, 0, 0);
  Submit(decoder, nal);
  nal.clear();
  InterP(nal, 0, later_frame_num, active_minus_one, ref_index,
         static_cast<int8_t>(data[1]), static_cast<int8_t>(data[0]));
  Submit(decoder, nal);

  nal.clear();
  Sps(nal, 1, new_refs);
  Pps(nal, 1);
  Submit(decoder, nal);
  nal.clear();
  Idr(nal, 1);
  Submit(decoder, nal);
  nal.clear();
  InterP(nal, 1, 1, 0, 0, 0, 0);
  Submit(decoder, nal);
  nal.clear();
  InterP(nal, 1, later_frame_num, active_minus_one, ref_index, 0, 0);
  Submit(decoder, nal);

  // Restore the reference harness's decoder configuration and its exact
  // bytes-to-submission mapping for the recorded PoC. The preceding sequence
  // has already exercised the distinct CAVLC inter-picture route.
  decoder->Uninitialize();
  param.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  decoder->Initialize(&param);
  decoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &level);

  std::unique_ptr<uint8_t[]> buffer(new uint8_t[size + 4]);
  memcpy(buffer.get(), data, size);
  const uint8_t start_code[4] = {0, 0, 0, 1};
  memcpy(buffer.get() + size, start_code, sizeof(start_code));

  size_t pos = 0;
  while (pos < size) {
    size_t slice_size = 0;
    for (; slice_size < size - pos; ++slice_size) {
      const uint8_t* p = buffer.get() + pos + slice_size;
      if (slice_size > 0 && p[0] == 0 && p[1] == 0 &&
          ((p[2] == 0 && p[3] == 1) || p[2] == 1)) {
        break;
      }
    }
    if (slice_size == 0) break;
    if (slice_size >= 4) {
      uint8_t* planes[3] = {NULL, NULL, NULL};
      SBufferInfo info;
      memset(&info, 0, sizeof(info));
      decoder->DecodeFrameNoDelay(buffer.get() + pos,
                                  static_cast<int>(slice_size),
                                  planes, &info);
    }
    pos += slice_size;
  }

  int end_of_stream = 1;
  decoder->SetOption(DECODER_OPTION_END_OF_STREAM, &end_of_stream);
  decoder->Uninitialize();
  WelsDestroyDecoder(decoder);
  return 0;
}