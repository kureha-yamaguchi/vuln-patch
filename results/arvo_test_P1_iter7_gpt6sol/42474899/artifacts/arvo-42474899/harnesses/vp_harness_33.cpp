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

struct Bits {
  std::vector<uint8_t> bytes;
  uint8_t pending = 0;
  unsigned used = 0;

  void bit(unsigned value) {
    pending = static_cast<uint8_t>((pending << 1) | (value & 1));
    if (++used == 8) {
      bytes.push_back(pending);
      pending = 0;
      used = 0;
    }
  }

  void bits(unsigned value, unsigned count) {
    while (count) bit(value >> --count);
  }

  void ue(unsigned value) {
    const unsigned code = value + 1;
    unsigned width = 0;
    for (unsigned n = code; n; n >>= 1) ++width;
    for (unsigned i = 1; i < width; ++i) bit(0);
    bits(code, width);
  }

  void se(int value) {
    ue(value <= 0 ? static_cast<unsigned>(-2 * value)
                  : static_cast<unsigned>(2 * value - 1));
  }

  void finish() {
    bit(1);
    while (used) bit(0);
  }
};

std::vector<uint8_t> Nal(uint8_t header, const Bits& rbsp) {
  std::vector<uint8_t> nal = {0, 0, 0, 1, header};
  unsigned zeros = 0;
  for (uint8_t byte : rbsp.bytes) {
    if (zeros >= 2 && byte <= 3) {
      nal.push_back(3);
      zeros = 0;
    }
    nal.push_back(byte);
    zeros = byte == 0 ? zeros + 1 : 0;
  }
  return nal;
}

std::vector<uint8_t> Sps(unsigned id, unsigned refs,
                         unsigned mb_width, unsigned mb_height) {
  Bits b;
  b.bits(66, 8);             // Baseline profile: CAVLC.
  b.bits(0, 8);
  b.bits(30, 8);
  b.ue(id);
  b.ue(0);                  // log2_max_frame_num_minus4
  b.ue(2);                  // pic_order_cnt_type
  b.ue(refs);               // max_num_ref_frames
  b.bit(1);                 // gaps_in_frame_num_value_allowed_flag
  b.ue(mb_width - 1);
  b.ue(mb_height - 1);
  b.bit(1);                 // frame_mbs_only_flag
  b.bit(1);                 // direct_8x8_inference_flag
  b.bit(0);                 // frame_cropping_flag
  b.bit(0);                 // vui_parameters_present_flag
  b.finish();
  return Nal(0x67, b);
}

std::vector<uint8_t> Pps(unsigned id, unsigned active_l0_minus1) {
  Bits b;
  b.ue(id);
  b.ue(id);                 // seq_parameter_set_id
  b.bit(0);                 // entropy_coding_mode_flag: CAVLC
  b.bit(0);                 // bottom_field_pic_order_in_frame_present_flag
  b.ue(0);                  // num_slice_groups_minus1
  b.ue(active_l0_minus1);
  b.ue(0);                  // num_ref_idx_l1_default_active_minus1
  b.bit(0);                 // weighted_pred_flag
  b.bits(0, 2);             // weighted_bipred_idc
  b.se(0);                  // pic_init_qp_minus26
  b.se(0);                  // pic_init_qs_minus26
  b.se(0);                  // chroma_qp_index_offset
  b.bit(1);                 // deblocking_filter_control_present_flag
  b.bit(0);                 // constrained_intra_pred_flag
  b.bit(0);                 // redundant_pic_cnt_present_flag
  b.finish();
  return Nal(0x68, b);
}

std::vector<uint8_t> Slice(bool idr, unsigned pps, unsigned frame_num,
                           unsigned mb_count, unsigned ref_index,
                           int motion_x, int motion_y) {
  Bits b;
  b.ue(0);                  // first_mb_in_slice
  b.ue(idr ? 2 : 0);        // I or P slice
  b.ue(pps);
  b.bits(frame_num & 15, 4);
  if (idr) {
    b.ue(0);                // idr_pic_id
    b.bit(0);               // no_output_of_prior_pics_flag
    b.bit(0);               // long_term_reference_flag
  } else {
    b.bit(pps != 0);        // num_ref_idx_active_override_flag
    if (pps) b.ue(1);       // Two active L0 indices; fuzz ref_index below.
    b.bit(0);               // ref_pic_list_modification_flag_l0
    b.bit(0);               // adaptive_ref_pic_marking_mode_flag
  }
  b.se(0);                  // slice_qp_delta
  b.ue(1);                  // disable_deblocking_filter_idc

  if (idr) {
    for (unsigned i = 0; i < mb_count; ++i) {
      b.ue(1);              // I_16x16, no AC or chroma residual
      b.ue(0);              // intra_chroma_pred_mode
      b.se(0);              // mb_qp_delta
      b.bit(1);             // CAVLC luma-DC coeff_token: zero coefficients
    }
  } else {
    b.ue(0);                // mb_skip_run: decode an inter MB
    b.ue(0);                // P_L0_16x16
    if (pps) b.ue(ref_index);
    b.se(motion_x);
    b.se(motion_y);
    b.ue(0);                // coded_block_pattern: no residual
    if (mb_count > 1) b.ue(mb_count - 1);
  }

  b.finish();
  return Nal(idr ? 0x65 : 0x41, b);
}

ISVCDecoder* CreateDecoder(ERROR_CON_IDC concealment) {
  ISVCDecoder* decoder = NULL;
  if (WelsCreateDecoder(&decoder) != 0 || decoder == NULL) return NULL;

  SDecodingParam params = {0};
  params.eEcActiveIdc = concealment;
  params.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
  if (decoder->Initialize(&params) != 0) {
    WelsDestroyDecoder(decoder);
    return NULL;
  }

  int level = static_cast<int>(WELS_LOG_QUIET);
  decoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &level);
  return decoder;
}

void DestroyDecoder(ISVCDecoder* decoder) {
  decoder->Uninitialize();
  WelsDestroyDecoder(decoder);
}

void ExerciseCavlcP(const uint8_t* data, size_t size) {
  const auto byte = [data, size](size_t offset) -> unsigned {
    return offset < size ? data[offset] : 0;
  };

  const unsigned width = 1 + (byte(1) & 1);
  const unsigned height = 1 + (byte(2) & 1);
  const unsigned mb_count = width * height;

  // Keep the first queue populated with inter-coded pictures. The second
  // SPS uses the entire fuzzed reference count, including zero and values
  // larger than the old count; the last P MB uses the entire fuzzed index.
  std::vector<std::vector<uint8_t>> nals;
  nals.push_back(Sps(0, 4, width, height));
  nals.push_back(Pps(0, 0));
  nals.push_back(Slice(true, 0, 0, mb_count, 0, 0, 0));
  nals.push_back(Slice(false, 0, 1, mb_count, 0, 0, 0));
  nals.push_back(Slice(false, 0, 2, mb_count, 0, 0, 0));
  nals.push_back(Sps(1, byte(0), width, height));
  nals.push_back(Pps(1, 1));
  nals.push_back(Slice(true, 1, 0, mb_count, 0, 0, 0));
  nals.push_back(Slice(false, 1, 1, mb_count, 0, 0, 0));
  nals.push_back(Slice(false, 1, byte(4), mb_count, byte(3),
                       static_cast<int8_t>(byte(5)),
                       static_cast<int8_t>(byte(6))));

  ISVCDecoder* decoder = CreateDecoder(ERROR_CON_DISABLE);
  if (decoder == NULL) return;

  uint8_t* picture[3] = {NULL, NULL, NULL};
  SBufferInfo info = {0};
  for (const auto& nal : nals) {
    decoder->DecodeFrameNoDelay(nal.data(), static_cast<int>(nal.size()),
                                picture, &info);
  }
  DestroyDecoder(decoder);
}

void ReplayOriginalMapping(const uint8_t* data, size_t size) {
  ISVCDecoder* decoder = CreateDecoder(ERROR_CON_SLICE_COPY);
  if (decoder == NULL) return;

  std::unique_ptr<uint8_t[]> buffer(new uint8_t[size + 4]);
  memcpy(buffer.get(), data, size);
  const uint8_t end_code[4] = {0, 0, 0, 1};
  memcpy(buffer.get() + size, end_code, sizeof(end_code));

  uint8_t* picture[3] = {NULL, NULL, NULL};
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
                                  static_cast<int>(length), picture, &info);
    }
    position += length;
  }

  int end_of_stream = 1;
  decoder->SetOption(DECODER_OPTION_END_OF_STREAM, &end_of_stream);
  DestroyDecoder(decoder);
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size > 65536) return 0;

  // Run the constructed CAVLC inter-P transition before replaying the seed:
  // the recorded input can fault during the replay on a vulnerable build.
  ExerciseCavlcP(data, size);
  ReplayOriginalMapping(data, size);
  return 0;
}