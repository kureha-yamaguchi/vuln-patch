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
  unsigned used = 0;

  void Bit(unsigned value) {
    if (used == 0) bytes.push_back(0);
    bytes.back() |= static_cast<uint8_t>((value & 1u) << (7 - used));
    used = (used + 1) & 7;
  }

  void UInt(uint32_t value, unsigned count) {
    for (unsigned i = count; i != 0; --i) Bit(value >> (i - 1));
  }

  void UE(uint32_t value) {
    uint32_t code = value + 1;
    unsigned leading = 0;
    for (uint32_t n = code; n > 1; n >>= 1) ++leading;
    for (unsigned i = 0; i < leading; ++i) Bit(0);
    UInt(code, leading + 1);
  }

  void Finish() {
    Bit(1);  // rbsp_stop_one_bit
    while (used != 0) Bit(0);
  }
};

std::vector<uint8_t> Nal(uint8_t header, const Bits& bits) {
  std::vector<uint8_t> out = {0, 0, 0, 1, header};
  unsigned zeros = 0;
  for (uint8_t byte : bits.bytes) {
    if (zeros >= 2 && byte <= 3) {
      out.push_back(3);  // Annex-B emulation prevention
      zeros = 0;
    }
    out.push_back(byte);
    zeros = byte == 0 ? zeros + 1 : 0;
  }
  return out;
}

std::vector<uint8_t> Sps(uint8_t id, uint8_t refs,
                         uint8_t width_minus_one, uint8_t height_minus_one) {
  Bits b;
  b.UInt(66, 8);   // Baseline profile
  b.UInt(0, 8);
  b.UInt(40, 8);   // level_idc
  b.UE(id);
  b.UE(0);         // log2_max_frame_num_minus4
  b.UE(0);         // pic_order_cnt_type
  b.UE(0);         // log2_max_pic_order_cnt_lsb_minus4
  b.UE(refs);      // num_ref_frames: retain the fuzzed value
  b.Bit(0);        // gaps_in_frame_num_value_allowed_flag
  b.UE(width_minus_one);
  b.UE(height_minus_one);
  b.Bit(1);        // frame_mbs_only_flag
  b.Bit(1);        // direct_8x8_inference_flag
  b.Bit(0);        // frame_cropping_flag
  b.Bit(0);        // vui_parameters_present_flag
  b.Finish();
  return Nal(0x67, b);
}

std::vector<uint8_t> Pps(uint8_t id) {
  Bits b;
  b.UE(id);
  b.UE(id);
  b.Bit(0);        // entropy_coding_mode_flag
  b.Bit(0);        // bottom_field_pic_order_in_frame_present_flag
  b.UE(0);         // num_slice_groups_minus1
  b.UE(0);         // num_ref_idx_l0_default_active_minus1
  b.UE(0);         // num_ref_idx_l1_default_active_minus1
  b.Bit(0);        // weighted_pred_flag
  b.UInt(0, 2);    // weighted_bipred_idc
  b.UE(0);         // pic_init_qp_minus26
  b.UE(0);         // pic_init_qs_minus26
  b.UE(0);         // chroma_qp_index_offset
  b.Bit(1);        // deblocking_filter_control_present_flag
  b.Bit(0);        // constrained_intra_pred_flag
  b.Bit(0);        // redundant_pic_cnt_present_flag
  b.Finish();
  return Nal(0x68, b);
}

std::vector<uint8_t> Slice(uint8_t pps_id, bool idr,
                           const uint8_t* data, size_t size) {
  Bits b;
  b.UE(0);                   // first_mb_in_slice
  b.UE(idr ? 2 : 0);         // I or P slice
  b.UE(pps_id);
  b.UInt(idr ? 0 : 1, 4);    // frame_num
  if (idr) b.UE(0);          // idr_pic_id
  b.UInt(idr ? 0 : 2, 4);    // pic_order_cnt_lsb
  if (!idr) {
    b.Bit(0);                // num_ref_idx_active_override_flag
    b.Bit(0);                // ref_pic_list_modification_flag_l0
    b.Bit(0);                // adaptive_ref_pic_marking_mode_flag
  } else {
    b.Bit(0);                // no_output_of_prior_pics_flag
    b.Bit(0);                // long_term_reference_flag
  }
  b.UE(0);                   // slice_qp_delta
  b.UE(0);                   // disable_deblocking_filter_idc
  b.UE(0);                   // slice_alpha_c0_offset_div2
  b.UE(0);                   // slice_beta_offset_div2
  const size_t payload_size = size < 48 ? size : 48;
  for (size_t i = 0; i < payload_size; ++i) b.UInt(data[i], 8);
  b.Finish();
  return Nal(idr ? 0x65 : 0x41, b);
}

bool StartCode(const uint8_t* data, size_t size, size_t at) {
  return at + 2 < size && data[at] == 0 && data[at + 1] == 0 &&
         (data[at + 2] == 1 ||
          (at + 3 < size && data[at + 2] == 0 && data[at + 3] == 1));
}

void Submit(ISVCDecoder* decoder, const std::vector<uint8_t>& nal,
            uint8_t** dst, SBufferInfo* info) {
  decoder->DecodeFrame2(nal.data(), static_cast<int>(nal.size()), dst, info);
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (data == NULL || size < 6 || size > 4096) return 0;

  std::unique_ptr<uint8_t[]> buffer(new uint8_t[size + 4]);
  memcpy(buffer.get(), data, size);
  const uint8_t trailing_start_code[4] = {0, 0, 0, 1};
  memcpy(buffer.get() + size, trailing_start_code, 4);

  ISVCDecoder* decoder = NULL;
  if (WelsCreateDecoder(&decoder) != 0 || decoder == NULL) return 0;

  SDecodingParam params = {0};
  params.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  params.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
  if (decoder->Initialize(&params) != 0) {
    WelsDestroyDecoder(decoder);
    return 0;
  }

  int trace_level = static_cast<int>(WELS_LOG_QUIET);
  decoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &trace_level);

  uint8_t* dst[3] = {NULL, NULL, NULL};
  SBufferInfo info;
  memset(&info, 0, sizeof(info));

  // Exercise the legacy public entry point on the seed's first complete
  // Annex-B NAL before the anchored DecodeFrame2 submission.
  size_t first_end = size;
  if (StartCode(buffer.get(), size, 0)) {
    for (size_t i = 3; i < size; ++i) {
      if (StartCode(buffer.get(), size, i)) {
        first_end = i;
        break;
      }
    }
  }
  if (first_end >= 4) {
    int stride[2] = {0, 0};
    int width = 0;
    int height = 0;
    decoder->DecodeFrame(buffer.get(), static_cast<int>(first_end),
                         dst, stride, width, height);
  }

  // Keep the entire recorded input byte-for-byte unchanged for this anchor.
  decoder->DecodeFrame2(buffer.get(), static_cast<int>(size), dst, &info);

  // Also submit its original start-code-delimited NALs without NoDelay's
  // implicit drain between submissions.
  size_t pos = 0;
  unsigned chunks = 0;
  while (pos < size && chunks++ < 16) {
    size_t end = size;
    for (size_t i = pos + 3; i < size; ++i) {
      if (StartCode(buffer.get(), size, i)) {
        end = i;
        break;
      }
    }
    if (end <= pos) break;
    if (end - pos >= 4) {
      decoder->DecodeFrame2(buffer.get() + pos,
                            static_cast<int>(end - pos), dst, &info);
    }
    pos = end;
  }

  // The first three fuzz bytes directly control dimensions and DPB sizes
  // in additional, validly framed SPS/PPS/slice submissions. An oversized
  // combination is skipped rather than changing any encoded field value.
  const uint8_t mb_width_minus_one = data[0];
  const uint8_t mb_height_minus_one = data[5];
  const uint8_t refs_before = data[2];
  const uint8_t refs_after = data[1];
  const uint8_t larger_refs =
      refs_before > refs_after ? refs_before : refs_after;
  const uint64_t estimated_mbs =
      (uint64_t(mb_width_minus_one) + 1) *
      (uint64_t(mb_height_minus_one) + 1) *
      (uint64_t(larger_refs) + 1);

  if (estimated_mbs <= 8192) {
    Submit(decoder, Sps(0, refs_before, mb_width_minus_one,
                        mb_height_minus_one), dst, &info);
    Submit(decoder, Pps(0), dst, &info);
    Submit(decoder, Slice(0, true, data, size), dst, &info);
    const std::vector<uint8_t> aud = {0, 0, 0, 1, 0x09, 0xf0};
    Submit(decoder, aud, dst, &info);

    Submit(decoder, Sps(1, refs_after, mb_width_minus_one,
                        mb_height_minus_one), dst, &info);
    Submit(decoder, Pps(1), dst, &info);
    Submit(decoder, Slice(1, false, data, size), dst, &info);
    Submit(decoder, aud, dst, &info);
  }

  decoder->DecodeFrame2(NULL, 0, dst, &info);
  decoder->Uninitialize();
  WelsDestroyDecoder(decoder);
  return 0;
}