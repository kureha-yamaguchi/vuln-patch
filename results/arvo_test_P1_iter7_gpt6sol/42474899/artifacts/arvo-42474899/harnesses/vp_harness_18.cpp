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
  Bits() : count_(0) { memset(bytes_, 0, sizeof(bytes_)); }

  void Bit(unsigned value) {
    if (count_ >= sizeof(bytes_) * 8) return;
    if (value) bytes_[count_ / 8] |= static_cast<uint8_t>(0x80u >> (count_ % 8));
    ++count_;
  }

  void Fixed(unsigned value, unsigned width) {
    for (unsigned i = width; i != 0; --i) Bit((value >> (i - 1)) & 1u);
  }

  void UE(unsigned value) {
    unsigned code = value + 1;
    unsigned width = 0;
    for (unsigned n = code; n; n >>= 1) ++width;
    for (unsigned i = 1; i < width; ++i) Bit(0);
    Fixed(code, width);
  }

  void SE(int value) {
    UE(value <= 0 ? static_cast<unsigned>(-2 * value)
                  : static_cast<unsigned>(2 * value - 1));
  }

  void Finish() {
    Bit(1);
    while (count_ % 8) Bit(0);
  }

  const uint8_t* Data() const { return bytes_; }
  size_t Size() const { return (count_ + 7) / 8; }

 private:
  uint8_t bytes_[128];
  size_t count_;
};

void AppendNal(std::vector<uint8_t>& out, uint8_t header, const Bits& rbsp) {
  out.push_back(0);
  out.push_back(0);
  out.push_back(0);
  out.push_back(1);
  out.push_back(header);

  unsigned zeros = 0;
  for (size_t i = 0; i < rbsp.Size(); ++i) {
    uint8_t byte = rbsp.Data()[i];
    if (zeros >= 2 && byte <= 3) {
      out.push_back(3);
      zeros = 0;
    }
    out.push_back(byte);
    zeros = byte == 0 ? zeros + 1 : 0;
  }
}

void AppendSps(std::vector<uint8_t>& out, unsigned refs, unsigned width) {
  Bits b;
  b.Fixed(66, 8);  // Baseline profile.
  b.Fixed(0, 8);
  b.Fixed(30, 8);
  b.UE(0);         // seq_parameter_set_id
  b.UE(0);         // log2_max_frame_num_minus4
  b.UE(0);         // pic_order_cnt_type
  b.UE(0);         // log2_max_pic_order_cnt_lsb_minus4
  b.UE(refs);      // max_num_ref_frames: retain the fuzz byte's full range.
  b.Bit(0);        // gaps_in_frame_num_value_allowed_flag
  b.UE(width - 1);
  b.UE(0);         // One macroblock high.
  b.Bit(1);        // frame_mbs_only_flag
  b.Bit(1);        // direct_8x8_inference_flag
  b.Bit(0);        // frame_cropping_flag
  b.Bit(0);        // vui_parameters_present_flag
  b.Finish();
  AppendNal(out, 0x67, b);
}

void AppendPps(std::vector<uint8_t>& out) {
  Bits b;
  b.UE(0); b.UE(0);  // PPS ID, SPS ID.
  b.Bit(0); b.Bit(0);
  b.UE(0);            // One slice group.
  b.UE(0); b.UE(0);   // Default reference counts.
  b.Bit(0); b.Fixed(0, 2);
  b.SE(0); b.SE(0); b.SE(0);
  b.Bit(1); b.Bit(0); b.Bit(0);
  b.Finish();
  AppendNal(out, 0x68, b);
}

void AppendIdr(std::vector<uint8_t>& out) {
  Bits b;
  b.UE(0); b.UE(2); b.UE(0);  // First MB, I slice, PPS 0.
  b.Fixed(0, 4);              // frame_num
  b.UE(0);                    // idr_pic_id
  b.Fixed(0, 4);              // pic_order_cnt_lsb
  b.Bit(0); b.Bit(0);         // IDR reference marking.
  b.SE(0); b.UE(1);           // QP delta; disable deblocking.
  b.UE(1); b.UE(0); b.SE(0);  // Intra16x16 MB.
  b.Bit(1);                   // Empty luma-DC coefficient token.
  b.Finish();
  AppendNal(out, 0x65, b);
}

void AppendSkippedP(std::vector<uint8_t>& out, unsigned frame,
                    unsigned width) {
  Bits b;
  b.UE(0); b.UE(0); b.UE(0);  // First MB, P slice, PPS 0.
  b.Fixed(frame & 15u, 4);
  b.Fixed((frame * 2u) & 15u, 4);
  b.Bit(0);                   // Default active reference count.
  b.Bit(0);                   // No reference-list modification.
  b.Bit(0);                   // No adaptive reference marking.
  b.SE(0); b.UE(1);           // QP delta; disable deblocking.
  b.UE(width);                // Skip every MB in the picture.
  b.Finish();
  AppendNal(out, 0x41, b);
}

void Submit(ISVCDecoder* decoder, const std::vector<uint8_t>& bytes,
            SBufferInfo* info, uint8_t** planes) {
  if (!bytes.empty())
    decoder->DecodeFrame2(bytes.data(), static_cast<int>(bytes.size()),
                          planes, info);
  decoder->DecodeFrame2(NULL, 0, planes, info);
}

bool StartCodeAt(const uint8_t* data, size_t size, size_t i) {
  return i + 2 < size && data[i] == 0 && data[i + 1] == 0 &&
         data[i + 2] == 1;
}

void ProbeDelayedRoute(const uint8_t* data, size_t size,
                       const SDecodingParam& parameters, int trace_level) {
  ISVCDecoder* decoder = NULL;
  WelsCreateDecoder(&decoder);
  if (!decoder) return;

  SDecodingParam params = parameters;
  decoder->Initialize(&params);
  decoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &trace_level);

  SBufferInfo info = {};
  uint8_t* planes[3] = {NULL, NULL, NULL};

  // Submit the seed's first SPS/PPS/slice group without the subsequent SPS
  // changes, then explicitly complete its pending access unit.
  size_t starts = 0;
  size_t prefix_end = 0;
  for (size_t i = 0; i + 2 < size; ++i) {
    if (StartCodeAt(data, size, i)) {
      if (++starts == 4) {
        prefix_end = i;
        break;
      }
      i += 2;
    }
  }
  if (starts >= 3) {
    if (!prefix_end) prefix_end = size;
    decoder->DecodeFrame2(data, static_cast<int>(prefix_end), planes, &info);
    decoder->DecodeFrame2(NULL, 0, planes, &info);
  }

  // A separate, small Annex-B sequence exercises delayed completion across
  // an SPS queue-size change. The replacement reference count is not clamped.
  const unsigned refs = size ? data[0] : 0;
  const unsigned width = 1u + (size > 1 ? (data[1] & 3u) : 0u);

  std::vector<uint8_t> initial;
  AppendSps(initial, 8, 1);
  AppendPps(initial);
  AppendIdr(initial);
  Submit(decoder, initial, &info, planes);

  std::vector<uint8_t> previous;
  AppendSkippedP(previous, 1, 1);
  Submit(decoder, previous, &info, planes);

  std::vector<uint8_t> changed;
  AppendSps(changed, refs, width);
  AppendPps(changed);
  AppendSkippedP(changed, 2, width);
  Submit(decoder, changed, &info, planes);

  std::vector<uint8_t> following;
  AppendSkippedP(following, 3, width);
  Submit(decoder, following, &info, planes);

  decoder->Uninitialize();
  WelsDestroyDecoder(decoder);
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size > 1u << 20) return 0;

  SDecodingParam params = {};
  params.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  params.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
  int trace_level = static_cast<int>(WELS_LOG_QUIET);

  ProbeDelayedRoute(data, size, params, trace_level);

  // Preserve the reference target's raw-byte mapping and NAL splitting for
  // the recorded seed. This decoder has no state inherited from the probe.
  ISVCDecoder* decoder = NULL;
  WelsCreateDecoder(&decoder);
  if (!decoder) return 0;
  decoder->Initialize(&params);
  decoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &trace_level);

  std::unique_ptr<uint8_t[]> buffer(new uint8_t[size + 4]);
  if (size) memcpy(buffer.get(), data, size);
  const uint8_t end_code[4] = {0, 0, 0, 1};
  memcpy(buffer.get() + size, end_code, sizeof(end_code));

  SBufferInfo info = {};
  uint8_t* planes[3] = {NULL, NULL, NULL};
  size_t position = 0;

  while (position < size) {
    size_t length = 0;
    for (; length < size - position; ++length) {
      const uint8_t* p = buffer.get() + position + length;
      if (length > 0 && p[0] == 0 && p[1] == 0 &&
          (p[2] == 1 || (p[2] == 0 && p[3] == 1)))
        break;
    }

    if (length < 4) {
      if (!length) break;
      position += length;
      continue;
    }

    decoder->DecodeFrameNoDelay(buffer.get() + position,
                                static_cast<int>(length), planes, &info);
    position += length;
  }

  int end_of_stream = 1;
  decoder->SetOption(DECODER_OPTION_END_OF_STREAM, &end_of_stream);
  decoder->Uninitialize();
  WelsDestroyDecoder(decoder);
  return 0;
}