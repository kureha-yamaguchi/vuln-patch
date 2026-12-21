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

ISVCDecoder* CreateDecoder() {
  ISVCDecoder* decoder = NULL;
  SDecodingParam params = {0};
  params.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  params.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;

  WelsCreateDecoder(&decoder);
  if (decoder != NULL) {
    decoder->Initialize(&params);
    int level = static_cast<int>(WELS_LOG_QUIET);
    decoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &level);
  }
  return decoder;
}

void DestroyDecoder(ISVCDecoder* decoder) {
  if (decoder != NULL) {
    decoder->Uninitialize();
    WelsDestroyDecoder(decoder);
  }
}

struct Bits {
  std::vector<uint8_t> bytes;
  unsigned count = 0;

  void Bit(unsigned value) {
    if ((count & 7u) == 0) bytes.push_back(0);
    bytes.back() |= static_cast<uint8_t>((value & 1u) << (7u - (count & 7u)));
    ++count;
  }

  void Value(unsigned value, unsigned width) {
    for (unsigned i = width; i != 0; --i) Bit(value >> (i - 1));
  }

  void UE(unsigned value) {
    unsigned code = value + 1;
    unsigned width = 0;
    for (unsigned n = code; n != 0; n >>= 1) ++width;
    for (unsigned i = 1; i < width; ++i) Bit(0);
    Value(code, width);
  }

  void AlignZero() {
    while (count & 7u) Bit(0);
  }

  void Byte(uint8_t value) {
    AlignZero();
    bytes.push_back(value);
    count += 8;
  }

  void Finish() {
    Bit(1);
    AlignZero();
  }
};

std::vector<uint8_t> MakeSps(unsigned id, unsigned refs,
                             unsigned width, unsigned height) {
  Bits b;
  b.Byte(0x42);  // Baseline profile.
  b.Byte(0x00);
  b.Byte(0x1e);
  b.UE(id);
  b.UE(0);       // log2_max_frame_num_minus4
  b.UE(0);       // pic_order_cnt_type
  b.UE(0);       // log2_max_pic_order_cnt_lsb_minus4
  b.UE(refs);    // max_num_ref_frames: retain the entire fuzzed byte range.
  b.Bit(0);      // gaps_in_frame_num_value_allowed_flag
  b.UE(width - 1);
  b.UE(height - 1);
  b.Bit(1);      // frame_mbs_only_flag
  b.Bit(1);      // direct_8x8_inference_flag
  b.Bit(0);      // frame_cropping_flag
  b.Bit(0);      // vui_parameters_present_flag
  b.Finish();
  return b.bytes;
}

std::vector<uint8_t> MakePps(unsigned id, unsigned sps_id) {
  Bits b;
  b.UE(id);
  b.UE(sps_id);
  b.Bit(0);      // CAVLC
  b.Bit(0);      // bottom_field_pic_order_in_frame_present_flag
  b.UE(0);       // num_slice_groups_minus1
  b.UE(0);       // num_ref_idx_l0_default_active_minus1
  b.UE(0);       // num_ref_idx_l1_default_active_minus1
  b.Bit(0);      // weighted_pred_flag
  b.Value(0, 2); // weighted_bipred_idc
  b.UE(0);       // pic_init_qp_minus26
  b.UE(0);       // pic_init_qs_minus26
  b.UE(0);       // chroma_qp_index_offset
  b.Bit(0);      // deblocking_filter_control_present_flag
  b.Bit(0);      // constrained_intra_pred_flag
  b.Bit(0);      // redundant_pic_cnt_present_flag
  b.Finish();
  return b.bytes;
}

std::vector<uint8_t> MakeIdr(unsigned pps_id, unsigned width,
                             unsigned height, const uint8_t* data,
                             size_t size) {
  Bits b;
  b.UE(0);       // first_mb_in_slice
  b.UE(2);       // I slice
  b.UE(pps_id);
  b.Value(0, 4); // frame_num
  b.UE(0);       // idr_pic_id
  b.Value(0, 4); // pic_order_cnt_lsb
  b.Bit(0);      // no_output_of_prior_pics_flag
  b.Bit(0);      // long_term_reference_flag
  b.UE(0);       // slice_qp_delta

  for (unsigned mb = 0; mb < width * height; ++mb) {
    b.UE(25);    // I_PCM macroblock
    b.AlignZero();
    for (unsigned j = 0; j < 384; ++j)
      b.Byte(data[(static_cast<size_t>(mb) * 384 + j) % size]);
  }
  b.Finish();
  return b.bytes;
}

std::vector<uint8_t> MakePSkip(unsigned pps_id, unsigned width,
                               unsigned height, unsigned frame) {
  Bits b;
  b.UE(0);
  b.UE(0);                 // P slice
  b.UE(pps_id);
  b.Value(frame & 15u, 4); // frame_num
  b.Value(frame & 15u, 4); // pic_order_cnt_lsb
  b.Bit(0);                // num_ref_idx_active_override_flag
  b.Bit(0);                // ref_pic_list_modification_flag_l0
  b.Bit(0);                // adaptive_ref_pic_marking_mode_flag
  b.UE(0);                 // slice_qp_delta
  b.UE(width * height);    // mb_skip_run
  b.Finish();
  return b.bytes;
}

void SubmitNal(ISVCDecoder* decoder, uint8_t header,
               const std::vector<uint8_t>& rbsp,
               uint8_t* output[3], SBufferInfo* info) {
  std::vector<uint8_t> nal;
  nal.reserve(rbsp.size() + 16);
  nal.push_back(0);
  nal.push_back(0);
  nal.push_back(0);
  nal.push_back(1);
  nal.push_back(header);

  unsigned zeroes = 0;
  for (uint8_t byte : rbsp) {
    if (zeroes >= 2 && byte <= 3) {
      nal.push_back(3); // Annex-B emulation-prevention byte.
      zeroes = 0;
    }
    nal.push_back(byte);
    zeroes = byte == 0 ? zeroes + 1 : 0;
  }
  decoder->DecodeFrame2(nal.data(), static_cast<int>(nal.size()), output, info);
}

void Drain(ISVCDecoder* decoder, uint8_t* output[3], SBufferInfo* info) {
  decoder->DecodeFrame2(NULL, 0, output, info);
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size > 16384) return 0;

  // Anchor: preserve the reference target's exact NAL boundaries, input
  // bytes, decoder options, and per-NAL zero-length completion. These two
  // calls are the calls made by DecodeFrameNoDelay, but expose the explicit
  // DecodeFrame2 drain used by the delayed-decode route.
  ISVCDecoder* decoder = CreateDecoder();
  if (decoder == NULL) return 0;

  std::unique_ptr<uint8_t[]> buffer(new uint8_t[size + 4]);
  if (size != 0) memcpy(buffer.get(), data, size);
  const uint8_t start_code[4] = {0, 0, 0, 1};
  memcpy(buffer.get() + size, start_code, 4);

  uint8_t* output[3] = {NULL, NULL, NULL};
  SBufferInfo info = {0};
  size_t position = 0;
  while (position < size) {
    size_t length = 0;
    for (; length < size && position + length + 3 < size + 4; ++length) {
      const size_t at = position + length;
      if (length > 0 && buffer[at] == 0 && buffer[at + 1] == 0 &&
          ((buffer[at + 2] == 0 && buffer[at + 3] == 1) ||
           buffer[at + 2] == 1))
        break;
    }
    if (length == 0) break;
    if (length >= 4) {
      decoder->DecodeFrame2(buffer.get() + position,
                            static_cast<int>(length), output, &info);
      Drain(decoder, output, &info);
    }
    position += length;
  }

  int32_t end_of_stream = 1;
  decoder->SetOption(DECODER_OPTION_END_OF_STREAM, &end_of_stream);
  DestroyDecoder(decoder);

  // A separate decoder takes the same, unmodified Annex-B input as one
  // delayed submission. Subsequent generated access units vary SPS queue
  // capacity and sequence ordering without changing the anchor's mapping.
  decoder = CreateDecoder();
  if (decoder == NULL) return 0;
  memset(&info, 0, sizeof(info));
  if (size >= 4) {
    decoder->DecodeFrame2(data, static_cast<int>(size), output, &info);
    Drain(decoder, output, &info);
  }

  if (size >= 12) {
    const unsigned first_id = data[1] & 31u;
    const unsigned second_id = data[3] & 31u;
    const unsigned first_pps = data[6];
    const unsigned second_pps = data[7];
    const unsigned first_width = 1u + (data[8] & 3u);
    const unsigned first_height = 1u + (data[9] & 3u);
    const unsigned next_width = 1u + (data[10] & 3u);
    const unsigned next_height = 1u + (data[11] & 3u);

    // Populate pictures and their references before replacing the queue.
    SubmitNal(decoder, 0x67,
              MakeSps(first_id, data[2], first_width, first_height),
              output, &info);
    SubmitNal(decoder, 0x68, MakePps(first_pps, first_id), output, &info);
    SubmitNal(decoder, 0x65,
              MakeIdr(first_pps, first_width, first_height, data, size),
              output, &info);
    for (unsigned frame = 1; frame <= 3; ++frame)
      SubmitNal(decoder, 0x41,
                MakePSkip(first_pps, first_width, first_height, frame),
                output, &info);
    Drain(decoder, output, &info);

    // Change resolution, then change only reference capacity. Both SPS
    // reference counts are encoded directly from fuzz bytes, including zero
    // and the full high end of their range.
    SubmitNal(decoder, 0x67,
              MakeSps(second_id, data[4], next_width, next_height),
              output, &info);
    SubmitNal(decoder, 0x68, MakePps(second_pps, second_id), output, &info);
    SubmitNal(decoder, 0x65,
              MakeIdr(second_pps, next_width, next_height, data, size),
              output, &info);
    for (unsigned frame = 1; frame <= 3; ++frame)
      SubmitNal(decoder, 0x41,
                MakePSkip(second_pps, next_width, next_height, frame),
                output, &info);
    Drain(decoder, output, &info);

    SubmitNal(decoder, 0x67,
              MakeSps(first_id, data[5], next_width, next_height),
              output, &info);
    SubmitNal(decoder, 0x68, MakePps(first_pps, first_id), output, &info);
    SubmitNal(decoder, 0x65,
              MakeIdr(first_pps, next_width, next_height, data, size),
              output, &info);
    Drain(decoder, output, &info);
  }

  DestroyDecoder(decoder);
  return 0;
}