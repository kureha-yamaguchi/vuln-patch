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
  void Put(unsigned value, unsigned count) {
    for (unsigned i = count; i != 0; --i) {
      if (bit_ == 0) bytes_.push_back(0);
      bytes_.back() |= ((value >> (i - 1)) & 1u) << (7 - bit_);
      bit_ = (bit_ + 1) & 7;
    }
  }

  void UE(unsigned value) {
    const unsigned n = value + 1;
    unsigned width = 0;
    for (unsigned x = n; x != 0; x >>= 1) ++width;
    Put(0, width - 1);
    Put(n, width);
  }

  void SEZero() { UE(0); }

  void AlignWithZero() {
    if (bit_) Put(0, 8 - bit_);
  }

  void Trailing() {
    Put(1, 1);
    AlignWithZero();
  }

  void Byte(uint8_t value) {
    AlignWithZero();
    bytes_.push_back(value);
  }

  const std::vector<uint8_t>& Bytes() const { return bytes_; }

 private:
  std::vector<uint8_t> bytes_;
  unsigned bit_ = 0;
};

std::vector<uint8_t> Nal(uint8_t header, const Bits& rbsp) {
  std::vector<uint8_t> out = {0, 0, 0, 1, header};
  unsigned zeros = 0;
  for (uint8_t byte : rbsp.Bytes()) {
    if (zeros >= 2 && byte <= 3) {
      out.push_back(3);
      zeros = 0;
    }
    out.push_back(byte);
    zeros = byte == 0 ? zeros + 1 : 0;
  }
  return out;
}

std::vector<uint8_t> Sps(unsigned id, unsigned refs) {
  Bits b;
  b.Put(66, 8);  // Baseline profile.
  b.Put(0, 8);
  b.Put(30, 8);
  b.UE(id);
  b.UE(0);       // Four-bit frame_num.
  b.UE(0);       // POC type 0.
  b.UE(0);       // Four-bit POC LSB.
  b.UE(refs);    // The queue-capacity control, not clamped to a safe value.
  b.Put(0, 1);   // No frame_num gaps.
  b.UE(0);       // One macroblock wide.
  b.UE(0);       // One macroblock high.
  b.Put(1, 1);   // Frame-only.
  b.Put(1, 1);   // Direct 8x8 inference.
  b.Put(0, 1);   // No crop.
  b.Put(0, 1);   // No VUI.
  b.Trailing();
  return Nal(0x67, b);
}

std::vector<uint8_t> Pps(unsigned id) {
  Bits b;
  b.UE(id);
  b.UE(id);
  b.Put(0, 1);   // CAVLC.
  b.Put(0, 1);
  b.UE(0);       // One slice group.
  b.UE(0);       // One default L0 reference.
  b.UE(0);
  b.Put(0, 1);
  b.Put(0, 2);
  b.SEZero();
  b.SEZero();
  b.SEZero();
  b.Put(1, 1);   // Deblocking-control syntax is present.
  b.Put(0, 1);
  b.Put(0, 1);
  b.Trailing();
  return Nal(0x68, b);
}

std::vector<uint8_t> Picture(unsigned id, unsigned frame,
                             bool idr, const uint8_t* data, size_t size,
                             size_t choice) {
  Bits b;
  b.UE(0);                 // first_mb_in_slice
  b.UE(idr ? 2 : 0);       // I or P
  b.UE(id);
  b.Put(frame & 15, 4);
  if (idr) b.UE(0);        // idr_pic_id
  b.Put(frame & 15, 4);    // pic_order_cnt_lsb

  if (idr) {
    b.Put(0, 1);           // no_output_of_prior_pics_flag
    b.Put(0, 1);           // long_term_reference_flag
  } else {
    b.Put(0, 1);           // num_ref_idx_active_override_flag
    const bool modify = size && (data[choice % size] & 1);
    b.Put(modify, 1);
    if (modify) {
      b.UE(0);             // Short-term reference-list modification.
      b.UE(size ? data[(choice + 1) % size] & 15 : 0);
      b.UE(3);             // End of modifications.
    }
    b.Put(0, 1);           // adaptive_ref_pic_marking_mode_flag
  }

  b.SEZero();              // slice_qp_delta
  b.UE(1);                 // Disable deblocking; no offset fields.
  if (idr) {
    b.UE(25);              // I_PCM for the sole macroblock.
    b.AlignWithZero();
    for (unsigned i = 0; i < 384; ++i)
      b.Byte(static_cast<uint8_t>(
          0x80 | (size ? data[(choice + i) % size] & 0x7f : 0)));
  } else {
    b.UE(1);               // Skip the sole P macroblock.
  }
  b.Trailing();
  return Nal(idr ? 0x65 : 0x41, b);
}

void Submit(ISVCDecoder* decoder, const std::vector<uint8_t>& nal,
            unsigned long long& timestamp) {
  uint8_t* planes[3] = {NULL, NULL, NULL};
  SBufferInfo info = {};
  info.uiInBsTimeStamp = ++timestamp;
  decoder->DecodeFrame2(nal.data(), static_cast<int>(nal.size()),
                        planes, &info);
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 8 || size > 4096) return 0;

  ISVCDecoder* decoder = NULL;
  if (WelsCreateDecoder(&decoder) != 0 || decoder == NULL) return 0;

  SDecodingParam param = {};
  param.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  param.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
  if (decoder->Initialize(&param) != 0) {
    WelsDestroyDecoder(decoder);
    return 0;
  }
  int level = static_cast<int>(WELS_LOG_QUIET);
  decoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &level);

  unsigned long long timestamp = 0;

  // Populate a same-resolution queue, including pictures whose reference
  // caches point to earlier pictures. Ten pictures target the high slots of
  // the queue requested by the five-reference SPS.
  Submit(decoder, Sps(0, 5), timestamp);
  Submit(decoder, Pps(0), timestamp);
  Submit(decoder, Picture(0, 0, true, data, size, 8), timestamp);
  for (unsigned frame = 1; frame <= 9; ++frame)
    Submit(decoder, Picture(0, frame, false, data, size, 8 + frame),
           timestamp);

  // Keep the dimensions identical. The first seed byte is zero, so the
  // recorded PoC starts with a request for one reference; mutations can
  // request the entire 1..256 range, including invalid capacities.
  Submit(decoder, Sps(1, static_cast<unsigned>(data[0]) + 1), timestamp);
  Submit(decoder, Pps(1), timestamp);
  Submit(decoder, Picture(1, 0, true, data, size, 24), timestamp);

  // Complete the pending access unit explicitly. This exercises the
  // CheckAndFinishLastPic route into ConstructAccessUnit and the
  // same-dimension shrink before replaying the original input.
  {
    uint8_t* planes[3] = {NULL, NULL, NULL};
    SBufferInfo info = {};
    info.uiInBsTimeStamp = ++timestamp;
    decoder->DecodeFrame2(NULL, 0, planes, &info);
  }

  // Preserve the reference harness's mapping of the recorded PoC: copy its
  // bytes unchanged, append a start-code sentinel, and submit each original
  // Annex-B NAL through DecodeFrameNoDelay.
  std::unique_ptr<uint8_t[]> buffer(new uint8_t[size + 4]);
  memcpy(buffer.get(), data, size);
  const uint8_t sentinel[4] = {0, 0, 0, 1};
  memcpy(buffer.get() + size, sentinel, sizeof(sentinel));

  for (size_t pos = 0; pos < size;) {
    size_t length = 0;
    while (pos + length < size) {
      const size_t at = pos + length;
      if (length > 0 &&
          ((at + 3 < size + 4 &&
            buffer[at] == 0 && buffer[at + 1] == 0 &&
            buffer[at + 2] == 0 && buffer[at + 3] == 1) ||
           (at + 2 < size + 4 &&
            buffer[at] == 0 && buffer[at + 1] == 0 &&
            buffer[at + 2] == 1)))
        break;
      ++length;
    }
    if (length >= 4) {
      uint8_t* planes[3] = {NULL, NULL, NULL};
      SBufferInfo info = {};
      info.uiInBsTimeStamp = ++timestamp;
      decoder->DecodeFrameNoDelay(buffer.get() + pos,
                                  static_cast<int>(length), planes, &info);
    }
    pos += length ? length : 1;
  }

  int end_of_stream = 1;
  decoder->SetOption(DECODER_OPTION_END_OF_STREAM, &end_of_stream);
  decoder->Uninitialize();
  WelsDestroyDecoder(decoder);
  return 0;
}