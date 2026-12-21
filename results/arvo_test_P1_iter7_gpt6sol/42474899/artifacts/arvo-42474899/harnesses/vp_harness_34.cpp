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

struct BitWriter {
  std::vector<uint8_t> bytes;
  uint8_t current = 0;
  unsigned used = 0;

  void Bit(unsigned value) {
    current = static_cast<uint8_t>((current << 1) | (value & 1));
    if (++used == 8) {
      bytes.push_back(current);
      current = 0;
      used = 0;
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
    Ue(value <= 0 ? static_cast<uint32_t>(-value) * 2
                  : static_cast<uint32_t>(value) * 2 - 1);
  }

  void AlignZero() {
    while (used) Bit(0);
  }

  void Finish() {
    Bit(1);
    AlignZero();
  }
};

void AppendNal(std::vector<uint8_t>& out, uint8_t header,
               const BitWriter& rbsp) {
  out.push_back(0);
  out.push_back(0);
  out.push_back(0);
  out.push_back(1);
  out.push_back(header);

  unsigned zeros = 0;
  for (uint8_t byte : rbsp.bytes) {
    if (zeros >= 2 && byte <= 3) {
      out.push_back(3);
      zeros = 0;
    }
    out.push_back(byte);
    zeros = byte == 0 ? zeros + 1 : 0;
  }
}

void AppendSps(std::vector<uint8_t>& out, uint32_t id, uint32_t refs) {
  BitWriter w;
  w.Bits(66, 8);  // Baseline profile.
  w.Bits(0, 8);
  w.Bits(30, 8);
  w.Ue(id);
  w.Ue(0);       // Four-bit frame_num.
  w.Ue(2);       // pic_order_cnt_type.
  w.Ue(refs);
  w.Bit(0);      // gaps_in_frame_num_value_allowed_flag.
  w.Ue(0);       // One macroblock wide.
  w.Ue(0);       // One macroblock high.
  w.Bit(1);      // frame_mbs_only_flag.
  w.Bit(1);      // direct_8x8_inference_flag.
  w.Bit(0);      // frame_cropping_flag.
  w.Bit(0);      // vui_parameters_present_flag.
  w.Finish();
  AppendNal(out, 0x67, w);
}

void AppendPps(std::vector<uint8_t>& out, uint32_t id) {
  BitWriter w;
  w.Ue(id);
  w.Ue(id);
  w.Bit(0);      // CAVLC, not CABAC.
  w.Bit(0);      // bottom_field_pic_order_in_frame_present_flag.
  w.Ue(0);       // One slice group.
  w.Ue(0);       // One default L0 reference.
  w.Ue(0);       // One default L1 reference.
  w.Bit(0);      // weighted_pred_flag.
  w.Bits(0, 2);
  w.Se(0);       // pic_init_qp_minus26.
  w.Se(0);       // pic_init_qs_minus26.
  w.Se(0);       // chroma_qp_index_offset.
  w.Bit(0);      // deblocking_filter_control_present_flag.
  w.Bit(0);      // constrained_intra_pred_flag.
  w.Bit(0);      // redundant_pic_cnt_present_flag.
  w.Finish();
  AppendNal(out, 0x68, w);
}

void AppendIdr(std::vector<uint8_t>& out, uint32_t pps,
               const uint8_t* data, size_t size) {
  BitWriter w;
  w.Ue(0);       // first_mb_in_slice.
  w.Ue(2);       // I slice.
  w.Ue(pps);
  w.Bits(0, 4);  // frame_num.
  w.Ue(0);       // idr_pic_id.
  w.Bit(0);      // no_output_of_prior_pics_flag.
  w.Bit(0);      // long_term_reference_flag.
  w.Se(0);       // slice_qp_delta.
  w.Ue(25);      // I_PCM macroblock: no residual bitstream to synthesize.
  w.AlignZero();

  for (size_t i = 0; i < 384; ++i) w.Bits(data[i % size], 8);
  w.Finish();
  AppendNal(out, 0x65, w);
}

void AppendInterP(std::vector<uint8_t>& out, uint32_t pps,
                  uint32_t frame_num, uint32_t active_minus_one,
                  uint32_t ref_index, int32_t mv_x, int32_t mv_y) {
  BitWriter w;
  w.Ue(0);                       // first_mb_in_slice.
  w.Ue(0);                       // P slice.
  w.Ue(pps);
  w.Bits(frame_num & 15, 4);
  w.Bit(1);                      // num_ref_idx_active_override_flag.
  w.Ue(active_minus_one);
  w.Bit(0);                      // ref_pic_list_reordering_flag_l0.
  w.Bit(0);                      // adaptive_ref_pic_marking_mode_flag.
  w.Se(0);                       // slice_qp_delta.
  w.Ue(0);                       // mb_skip_run: decode the macroblock.
  w.Ue(0);                       // P_L0_16x16 inter macroblock.
  if (active_minus_one) w.Ue(ref_index);
  w.Se(mv_x);
  w.Se(mv_y);
  w.Ue(0);                       // Zero coded-block pattern.
  w.Finish();
  AppendNal(out, 0x41, w);
}

ISVCDecoder* NewDecoder() {
  ISVCDecoder* decoder = NULL;
  if (WelsCreateDecoder(&decoder) != 0 || !decoder) return NULL;

  SDecodingParam param = {0};
  param.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  param.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
  if (decoder->Initialize(&param) != 0) {
    WelsDestroyDecoder(decoder);
    return NULL;
  }

  int level = static_cast<int>(WELS_LOG_QUIET);
  decoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &level);
  return decoder;
}

void RunCavlcSequence(const uint8_t* data, size_t size) {
  ISVCDecoder* decoder = NewDecoder();
  if (!decoder) return;

  uint8_t* planes[3] = {NULL, NULL, NULL};
  SBufferInfo info = {0};
  std::vector<uint8_t> packet;

  // The seed supplies five references here and one after the SPS change.
  // Both counts remain unmodified eight-bit fuzz-controlled values.
  AppendSps(packet, 0, data[39]);
  AppendPps(packet, 0);
  AppendIdr(packet, 0, data, size);
  info.uiInBsTimeStamp = data[21];
  decoder->DecodeFrameNoDelay(packet.data(), static_cast<int>(packet.size()),
                              planes, &info);

  const uint32_t first_frame = data[2] & 15;
  for (unsigned i = 0; i < 3; ++i) {
    packet.clear();
    AppendInterP(packet, 0, (first_frame + i) & 15, data[0], data[1],
                 static_cast<int8_t>(data[21]),
                 static_cast<int8_t>(data[22]));
    info.uiInBsTimeStamp = data[21 + i];
    decoder->DecodeFrameNoDelay(packet.data(), static_cast<int>(packet.size()),
                                planes, &info);
  }

  // Complete the changed-SPS access unit through delayed DecodeFrame2
  // submission and an explicit drain, then decode another inter P picture.
  packet.clear();
  AppendSps(packet, 1, data[2]);
  AppendPps(packet, 1);
  AppendIdr(packet, 1, data, size);
  info.uiInBsTimeStamp = data[33];
  decoder->DecodeFrame2(packet.data(), static_cast<int>(packet.size()),
                        planes, &info);
  decoder->DecodeFrame2(NULL, 0, planes, &info);

  packet.clear();
  AppendInterP(packet, 1, data[2] & 15, data[0], data[1],
               static_cast<int8_t>(data[33]),
               static_cast<int8_t>(data[34]));
  info.uiInBsTimeStamp = data[34];
  decoder->DecodeFrameNoDelay(packet.data(), static_cast<int>(packet.size()),
                              planes, &info);

  decoder->Uninitialize();
  WelsDestroyDecoder(decoder);
}

void ReplayOriginalMapping(const uint8_t* data, size_t size) {
  ISVCDecoder* decoder = NewDecoder();
  if (!decoder) return;

  std::unique_ptr<uint8_t[]> buffer(new uint8_t[size + 4]);
  const uint8_t terminator[4] = {0, 0, 0, 1};
  memcpy(buffer.get(), data, size);
  memcpy(buffer.get() + size, terminator, 4);

  uint8_t* planes[3] = {NULL, NULL, NULL};
  SBufferInfo info = {0};
  size_t position = 0;

  while (position < size) {
    size_t length = 0;
    for (; length < size - position; ++length) {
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
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 40 || size > 65536) return 0;

  RunCavlcSequence(data, size);
  ReplayOriginalMapping(data, size);
  return 0;
}