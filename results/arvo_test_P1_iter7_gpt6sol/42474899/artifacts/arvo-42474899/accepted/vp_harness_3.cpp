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

class BitWriter {
 public:
  std::vector<uint8_t> bytes;

  void Bit(uint32_t value) {
    if ((bits_ & 7) == 0) bytes.push_back(0);
    bytes.back() |= static_cast<uint8_t>((value & 1) << (7 - (bits_ & 7)));
    ++bits_;
  }

  void Bits(uint32_t value, unsigned count) {
    for (unsigned i = count; i != 0; --i) Bit(value >> (i - 1));
  }

  void Ue(uint32_t value) {
    const uint32_t code = value + 1;
    unsigned leading = 0;
    for (uint32_t n = code; n > 1; n >>= 1) ++leading;
    for (unsigned i = 0; i < leading; ++i) Bit(0);
    Bits(code, leading + 1);
  }

  void AlignWithZeros() {
    while (bits_ & 7) Bit(0);
  }

  void Byte(uint8_t value) {
    AlignWithZeros();
    bytes.push_back(value);
    bits_ += 8;
  }

  void TrailingBits() {
    Bit(1);
    AlignWithZeros();
  }

 private:
  size_t bits_ = 0;
};

std::vector<uint8_t> Sps(unsigned id, unsigned references) {
  BitWriter b;
  b.Byte(66);                 // Baseline profile.
  b.Byte(0);
  b.Byte(30);
  b.Ue(id);
  b.Ue(0);                    // Four-bit frame_num.
  b.Ue(2);                    // pic_order_cnt_type.
  b.Ue(references);           // max_num_ref_frames: preserve the fuzzed range.
  b.Bit(0);                   // gaps_in_frame_num_value_allowed_flag.
  b.Ue(0);                    // One macroblock wide.
  b.Ue(0);                    // One macroblock high.
  b.Bit(1);                   // frame_mbs_only_flag.
  b.Bit(1);                   // direct_8x8_inference_flag.
  b.Bit(0);                   // No cropping.
  b.Bit(0);                   // No VUI.
  b.TrailingBits();
  return b.bytes;
}

std::vector<uint8_t> Pps(unsigned id) {
  BitWriter b;
  b.Ue(id);
  b.Ue(id);                   // Corresponding SPS.
  b.Bit(0);                   // CAVLC.
  b.Bit(0);
  b.Ue(0);                    // One slice group.
  b.Ue(0);                    // One active L0 reference by default.
  b.Ue(0);
  b.Bit(0);                   // No weighted prediction.
  b.Bits(0, 2);
  b.Ue(0);                    // Three zero signed QP offsets.
  b.Ue(0);
  b.Ue(0);
  b.Bit(0);                   // No deblocking fields in slice headers.
  b.Bit(0);
  b.Bit(0);
  b.TrailingBits();
  return b.bytes;
}

std::vector<uint8_t> Idr(unsigned pps, const uint8_t* data, size_t size) {
  BitWriter b;
  b.Ue(0);                    // first_mb_in_slice.
  b.Ue(2);                    // I slice.
  b.Ue(pps);
  b.Bits(0, 4);               // frame_num.
  b.Ue(0);                    // idr_pic_id.
  b.Bit(0);                   // IDR reference marking flags.
  b.Bit(0);
  b.Ue(0);                    // slice_qp_delta = 0.
  b.Ue(25);                   // I_PCM macroblock.
  b.AlignWithZeros();

  // A complete 16x16 YUV420 I_PCM picture. The seed affects actual picture
  // contents without changing the Annex-B framing or slice syntax.
  for (size_t i = 0; i < 384; ++i)
    b.Byte(data[(i + 3) % size]);
  b.TrailingBits();
  return b.bytes;
}

std::vector<uint8_t> PSkip(unsigned pps, unsigned frame_num,
                           bool reorder, unsigned difference) {
  BitWriter b;
  b.Ue(0);                    // first_mb_in_slice.
  b.Ue(0);                    // P slice.
  b.Ue(pps);
  b.Bits(frame_num & 15, 4);
  b.Bit(0);                   // num_ref_idx_active_override_flag.
  b.Bit(reorder ? 1 : 0);     // ref_pic_list_reordering_flag_l0.
  if (reorder) {
    b.Ue(0);                  // Reorder by subtracting a picture number.
    b.Ue(difference);         // Fuzzed reference choice, not clamped.
    b.Ue(3);                  // End of reordering commands.
  }
  b.Bit(0);                   // adaptive_ref_pic_marking_mode_flag.
  b.Ue(0);                    // slice_qp_delta = 0.
  b.Ue(1);                    // Skip the sole macroblock.
  b.TrailingBits();
  return b.bytes;
}

void Submit(ISVCDecoder* decoder, uint8_t nal_header,
            const std::vector<uint8_t>& rbsp, unsigned long long timestamp) {
  std::vector<uint8_t> nal = {0, 0, 0, 1, nal_header};
  unsigned zeros = 0;
  for (uint8_t byte : rbsp) {
    if (zeros >= 2 && byte <= 3) {
      nal.push_back(3);       // Annex-B emulation prevention.
      zeros = 0;
    }
    nal.push_back(byte);
    zeros = byte == 0 ? zeros + 1 : 0;
  }

  uint8_t* output[3] = {NULL, NULL, NULL};
  SBufferInfo info = {0};
  info.uiInBsTimeStamp = timestamp;
  decoder->DecodeFrameNoDelay(nal.data(), static_cast<int>(nal.size()),
                              output, &info);
}

ISVCDecoder* NewDecoder() {
  ISVCDecoder* decoder = NULL;
  if (WelsCreateDecoder(&decoder) != 0 || decoder == NULL) return NULL;

  SDecodingParam parameters = {0};
  parameters.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  parameters.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
  if (decoder->Initialize(&parameters) != 0) {
    WelsDestroyDecoder(decoder);
    return NULL;
  }

  int level = static_cast<int>(WELS_LOG_QUIET);
  decoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &level);
  return decoder;
}

void CloseDecoder(ISVCDecoder* decoder) {
  decoder->Uninitialize();
  WelsDestroyDecoder(decoder);
}

void ExerciseSameResolutionShrink(const uint8_t* data, size_t size) {
  ISVCDecoder* decoder = NewDecoder();
  if (decoder == NULL) return;

  // The zero-valued seed byte selects eight initial references; nonzero
  // values are encoded directly, including values the decoder may reject.
  const unsigned old_refs = data[1] == 0 ? 8 : data[1];
  const unsigned new_refs = 1u + data[0];
  const unsigned pictures = 8u + (data[2] & 7u);
  unsigned long long timestamp = 1;

  Submit(decoder, 0x67, Sps(0, old_refs), timestamp++);
  Submit(decoder, 0x68, Pps(0), timestamp++);
  Submit(decoder, 0x65, Idr(0, data, size), timestamp++);

  // Advance the previously decoded picture through the old queue. Keep the
  // early P pictures valid so the last one can occupy a slot beyond the
  // capacity requested by the later SPS.
  for (unsigned frame = 1; frame <= pictures; ++frame) {
    const bool reorder = frame == pictures && (data[4] & 1);
    Submit(decoder, 0x41, PSkip(0, frame, reorder, data[5]),
           timestamp++);
  }

  // Same dimensions, different SPS/PPS and reference count: this requests
  // queue shrinkage without taking the resolution-change allocation branch.
  Submit(decoder, 0x67, Sps(1, new_refs), timestamp++);
  Submit(decoder, 0x68, Pps(1), timestamp++);
  Submit(decoder, 0x65, Idr(1, data, size), timestamp++);
  Submit(decoder, 0x41, PSkip(1, 1, (data[6] & 1) != 0, data[7]),
         timestamp++);

  CloseDecoder(decoder);
}

void ReplayOriginalMapping(const uint8_t* data, size_t size) {
  ISVCDecoder* decoder = NewDecoder();
  if (decoder == NULL) return;

  // Preserve the reference target's unmodified input bytes, appended start
  // code, Annex-B splitting, and DecodeFrameNoDelay submission.
  std::unique_ptr<uint8_t[]> buffer(new uint8_t[size + 4]);
  memcpy(buffer.get(), data, size);
  const uint8_t end_code[4] = {0, 0, 0, 1};
  memcpy(buffer.get() + size, end_code, sizeof(end_code));

  uint8_t* output[3] = {NULL, NULL, NULL};
  SBufferInfo info = {0};
  size_t position = 0;
  while (position < size) {
    size_t length = 0;
    for (; length < size - position; ++length) {
      const uint8_t* p = buffer.get() + position + length;
      if (length > 0 &&
          ((p[0] == 0 && p[1] == 0 && p[2] == 0 && p[3] == 1) ||
           (p[0] == 0 && p[1] == 0 && p[2] == 1)))
        break;
    }
    if (length == 0) break;
    if (length >= 4)
      decoder->DecodeFrameNoDelay(buffer.get() + position,
                                  static_cast<int>(length), output, &info);
    position += length;
  }

  int32_t end_of_stream = 1;
  decoder->SetOption(DECODER_OPTION_END_OF_STREAM, &end_of_stream);
  CloseDecoder(decoder);
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 8 || size > 65536) return 0;

  // Exercise the distinct same-resolution, previous-picture-in-tail route
  // before replaying the seed's original bytes on a fresh decoder.
  ExerciseSameResolutionShrink(data, size);
  ReplayOriginalMapping(data, size);
  return 0;
}