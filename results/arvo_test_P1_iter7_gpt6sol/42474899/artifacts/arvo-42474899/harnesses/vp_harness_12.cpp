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
  void Bit(unsigned value) {
    current_ = static_cast<uint8_t>((current_ << 1) | (value & 1));
    if (++used_ == 8) {
      bytes_.push_back(current_);
      current_ = 0;
      used_ = 0;
    }
  }

  void Bits(unsigned value, unsigned count) {
    while (count) Bit(value >> --count);
  }

  void UE(unsigned value) {
    const unsigned code = value + 1;
    unsigned width = 0;
    for (unsigned n = code; n; n >>= 1) ++width;
    for (unsigned i = 1; i < width; ++i) Bit(0);
    Bits(code, width);
  }

  void SE(int value) {
    UE(value <= 0 ? static_cast<unsigned>(-2 * value)
                  : static_cast<unsigned>(2 * value - 1));
  }

  void TrailingBits() {
    Bit(1);
    while (used_) Bit(0);
  }

  void CabacAlignment() {
    while (used_) Bit(1);
  }

  std::vector<uint8_t>& Bytes() { return bytes_; }

 private:
  std::vector<uint8_t> bytes_;
  uint8_t current_ = 0;
  unsigned used_ = 0;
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

std::vector<uint8_t> MakeSps(unsigned id, unsigned refs,
                             unsigned mb_width, unsigned mb_height) {
  BitWriter w;
  w.Bits(77, 8);                 // Main profile: CABAC is permitted.
  w.Bits(0, 8);                  // Constraint flags.
  w.Bits(30, 8);                 // level_idc.
  w.UE(id);
  w.UE(0);                      // log2_max_frame_num_minus4.
  w.UE(0);                      // pic_order_cnt_type.
  w.UE(0);                      // log2_max_pic_order_cnt_lsb_minus4.
  w.UE(refs);                   // max_num_ref_frames, from fuzz input.
  w.Bit(0);                     // gaps_in_frame_num_value_allowed_flag.
  w.UE(mb_width - 1);
  w.UE(mb_height - 1);
  w.Bit(1);                     // frame_mbs_only_flag.
  w.Bit(1);                     // direct_8x8_inference_flag.
  w.Bit(0);                     // frame_cropping_flag.
  w.Bit(0);                     // vui_parameters_present_flag.
  w.TrailingBits();
  return w.Bytes();
}

std::vector<uint8_t> MakePps(unsigned id) {
  BitWriter w;
  w.UE(id);
  w.UE(id);                     // seq_parameter_set_id.
  w.Bit(1);                     // entropy_coding_mode_flag: CABAC.
  w.Bit(0);                     // bottom_field_pic_order_in_frame_present.
  w.UE(0);                      // num_slice_groups_minus1.
  w.UE(0);                      // num_ref_idx_l0_default_active_minus1.
  w.UE(0);                      // num_ref_idx_l1_default_active_minus1.
  w.Bit(0);                     // weighted_pred_flag.
  w.Bits(0, 2);                 // weighted_bipred_idc.
  w.SE(0);                      // pic_init_qp_minus26.
  w.SE(0);                      // pic_init_qs_minus26.
  w.SE(0);                      // chroma_qp_index_offset.
  w.Bit(0);                     // deblocking_filter_control_present_flag.
  w.Bit(0);                     // constrained_intra_pred_flag.
  w.Bit(0);                     // redundant_pic_cnt_present_flag.
  w.TrailingBits();
  return w.Bytes();
}

std::vector<uint8_t> MakeSlice(unsigned pps, unsigned kind,
                               unsigned poc, const uint8_t* data,
                               size_t size, unsigned phase) {
  // kind: 0 = IDR/I, 1 = reference P, 2 = non-reference B.
  BitWriter w;
  w.UE(0);                      // first_mb_in_slice.
  w.UE(kind == 0 ? 2 : kind == 1 ? 0 : 1);
  w.UE(pps);
  w.Bits(kind == 0 ? 0 : kind, 4);  // frame_num.
  if (kind == 0) w.UE(phase);   // idr_pic_id.
  w.Bits(poc & 15, 4);

  if (kind == 2) w.Bit(1);      // direct_spatial_mv_pred_flag.
  if (kind != 0) {
    w.Bit(0);                   // num_ref_idx_active_override_flag.
    w.Bit(0);                   // ref_pic_list_modification_flag_l0.
    if (kind == 2) w.Bit(0);    // ref_pic_list_modification_flag_l1.
  }

  if (kind == 0) {
    w.Bit(0);                   // no_output_of_prior_pics_flag.
    w.Bit(0);                   // long_term_reference_flag.
  } else if (kind == 1) {
    w.Bit(0);                   // adaptive_ref_pic_marking_mode_flag.
  }

  if (kind != 0) w.UE(0);       // cabac_init_idc.
  w.SE(0);                      // slice_qp_delta.
  w.CabacAlignment();

  // Keep the CABAC-coded macroblock data under fuzzer control, in
  // particular the B-slice skip/direct/inter decision and reference bins.
  // A short fixed tail gives the arithmetic decoder room to finish a
  // one-macroblock slice.
  std::vector<uint8_t>& rbsp = w.Bytes();
  if (kind == 2) {
    rbsp.push_back(size > 12 ? data[12] : 0x7f);
    rbsp.push_back(size > 13 ? data[13] : 0xff);
    const size_t count = size < 96 ? size : 96;
    for (size_t i = 0; i < count; ++i) rbsp.push_back(data[i]);
  } else {
    rbsp.push_back(size > 14 + phase ? data[14 + phase] : 0x7f);
    rbsp.push_back(0xff);
    rbsp.push_back(0x00);
  }
  for (unsigned i = 0; i < 16; ++i) rbsp.push_back(0xff);
  rbsp.push_back(0x80);
  return rbsp;
}

void DecodeNal(ISVCDecoder* decoder, const std::vector<uint8_t>& nal,
               unsigned timestamp) {
  uint8_t* output[3] = {NULL, NULL, NULL};
  SBufferInfo info;
  memset(&info, 0, sizeof(info));
  info.uiInBsTimeStamp = timestamp;
  decoder->DecodeFrameNoDelay(nal.data(), static_cast<int>(nal.size()),
                              output, &info);
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size > 4096) return 0;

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

  // Preserve the reference target's mapping of the recorded PoC: append a
  // start code, split at the same Annex-B boundaries, and submit each
  // original byte span without rewriting its contents.
  std::unique_ptr<uint8_t[]> input(new uint8_t[size + 4]);
  if (size) memcpy(input.get(), data, size);
  const uint8_t terminator[4] = {0, 0, 0, 1};
  memcpy(input.get() + size, terminator, sizeof(terminator));

  size_t pos = 0;
  while (pos < size) {
    size_t length = 0;
    while (pos + length < size) {
      const uint8_t* p = input.get() + pos + length;
      if (length > 0 && p[0] == 0 && p[1] == 0 &&
          (p[2] == 1 || (p[2] == 0 && p[3] == 1))) {
        break;
      }
      ++length;
    }

    if (length == 0) break;
    if (length >= 4) {
      uint8_t* output[3] = {NULL, NULL, NULL};
      SBufferInfo info;
      memset(&info, 0, sizeof(info));
      decoder->DecodeFrameNoDelay(input.get() + pos,
                                  static_cast<int>(length), output, &info);
    }
    pos += length;
  }

  // Three small Main-profile sequences exercise CABAC B macroblocks on both
  // sides of changes to the picture-queue capacity. Each SPS consumes its
  // complete four-bit reference-count field; no count is forced to a
  // particular supposedly safe value.
  const unsigned refs[3] = {
      1u + (size > 3 ? (data[3] & 15u) : 7u),
      1u + (size > 4 ? (data[4] & 15u) : 4u),
      1u + (size > 5 ? (data[5] & 15u) : 0u)
  };
  const unsigned mb_width = 1u + (size > 6 ? (data[6] & 1u) : 0u);
  const unsigned mb_height = 1u + (size > 7 ? (data[7] & 1u) : 0u);
  const unsigned p_poc =
      2u * (1u + (size > 8 ? (data[8] & 3u) : 1u));
  const unsigned b_poc =
      (p_poc - 1u - (size > 9 ? (data[9] & 1u) : 0u)) & 15u;

  for (unsigned phase = 0; phase < 3; ++phase) {
    std::vector<uint8_t> nal;
    AppendNal(nal, 0x67, MakeSps(phase, refs[phase],
                                 mb_width, mb_height));
    DecodeNal(decoder, nal, phase * 16);

    nal.clear();
    AppendNal(nal, 0x68, MakePps(phase));
    DecodeNal(decoder, nal, phase * 16 + 1);

    for (unsigned kind = 0; kind < 3; ++kind) {
      nal.clear();
      const uint8_t header = kind == 0 ? 0x65 : kind == 1 ? 0x41 : 0x01;
      const unsigned poc = kind == 0 ? 0 : kind == 1 ? p_poc : b_poc;
      AppendNal(nal, header,
                MakeSlice(phase, kind, poc, data, size, phase));
      DecodeNal(decoder, nal, phase * 16 + 2 + kind);
    }
  }

  decoder->Uninitialize();
  WelsDestroyDecoder(decoder);
  return 0;
}