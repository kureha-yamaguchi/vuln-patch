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
    current_ = static_cast<uint8_t>((current_ << 1) | (value & 1));
    if (++used_ == 8) {
      bytes.push_back(current_);
      current_ = 0;
      used_ = 0;
    }
  }

  void U(unsigned value, unsigned width) {
    for (unsigned i = width; i != 0; --i)
      Bit(value >> (i - 1));
  }

  void UE(unsigned value) {
    unsigned code = value + 1;
    unsigned width = 0;
    for (unsigned v = code; v; v >>= 1) ++width;
    for (unsigned i = 1; i < width; ++i) Bit(0);
    U(code, width);
  }

  void SE(int value) {
    UE(value <= 0 ? static_cast<unsigned>(-2 * value)
                  : static_cast<unsigned>(2 * value - 1));
  }

  void AlignZero() {
    while (used_) Bit(0);
  }

  void Finish() {
    Bit(1);
    AlignZero();
  }

  std::vector<uint8_t> bytes;

 private:
  uint8_t current_ = 0;
  unsigned used_ = 0;
};

void AddNal(std::vector<uint8_t>& stream, uint8_t header, const Bits& rbsp) {
  stream.push_back(0);
  stream.push_back(0);
  stream.push_back(0);
  stream.push_back(1);
  stream.push_back(header);

  unsigned zeros = 0;
  for (uint8_t byte : rbsp.bytes) {
    if (zeros >= 2 && byte <= 3) {
      stream.push_back(3);
      zeros = 0;
    }
    stream.push_back(byte);
    zeros = byte == 0 ? zeros + 1 : 0;
  }
}

void AddSps(std::vector<uint8_t>& stream, unsigned id, unsigned refs,
            unsigned width_mbs, unsigned height_mbs, bool high_profile) {
  Bits b;
  b.U(high_profile ? 100 : 77, 8);
  b.U(0, 8);
  b.U(30, 8);
  b.UE(id);
  if (high_profile) {
    b.UE(1);  // chroma_format_idc: 4:2:0
    b.UE(0);  // bit_depth_luma_minus8
    b.UE(0);  // bit_depth_chroma_minus8
    b.Bit(0);
    b.Bit(0);  // seq_scaling_matrix_present_flag
  }
  b.UE(0);  // log2_max_frame_num_minus4
  b.UE(0);  // pic_order_cnt_type
  b.UE(0);  // log2_max_pic_order_cnt_lsb_minus4
  b.UE(refs);
  b.Bit(0);  // gaps_in_frame_num_value_allowed_flag
  b.UE(width_mbs - 1);
  b.UE(height_mbs - 1);
  b.Bit(1);  // frame_mbs_only_flag
  b.Bit(1);  // direct_8x8_inference_flag
  b.Bit(0);  // frame_cropping_flag
  b.Bit(0);  // vui_parameters_present_flag
  b.Finish();
  AddNal(stream, 0x67, b);
}

void AddPps(std::vector<uint8_t>& stream, unsigned id) {
  Bits b;
  b.UE(id);
  b.UE(id);  // seq_parameter_set_id
  b.Bit(0);  // entropy_coding_mode_flag: CAVLC
  b.Bit(0);  // bottom_field_pic_order_in_frame_present_flag
  b.UE(0);   // num_slice_groups_minus1
  b.UE(0);   // num_ref_idx_l0_default_active_minus1
  b.UE(0);   // num_ref_idx_l1_default_active_minus1
  b.Bit(0);  // weighted_pred_flag
  b.U(0, 2);
  b.SE(0);
  b.SE(0);
  b.SE(0);
  b.Bit(0);  // deblocking_filter_control_present_flag
  b.Bit(0);  // constrained_intra_pred_flag
  b.Bit(0);  // redundant_pic_cnt_present_flag
  b.Finish();
  AddNal(stream, 0x68, b);
}

void SliceHeader(Bits& b, unsigned pps, unsigned type, unsigned frame_num,
                 unsigned poc, bool idr, unsigned l0_minus1,
                 unsigned l1_minus1) {
  b.UE(0);     // first_mb_in_slice
  b.UE(type);  // I=2, P=0, B=1
  b.UE(pps);
  b.U(frame_num & 15, 4);
  if (idr) b.UE(0);
  b.U(poc & 15, 4);

  if (type == 1) b.Bit(1);  // direct_spatial_mv_pred_flag
  if (type == 0) {
    b.Bit(0);  // use PPS default active reference count
  } else if (type == 1) {
    b.Bit(1);  // override both B-slice reference counts
    b.UE(l0_minus1);
    b.UE(l1_minus1);
  }

  if (type != 2) {
    b.Bit(0);  // ref_pic_list_modification_flag_l0
    if (type == 1) b.Bit(0);  // ref_pic_list_modification_flag_l1
  }

  if (idr) {
    b.Bit(0);  // no_output_of_prior_pics_flag
    b.Bit(0);  // long_term_reference_flag
  } else if (type == 0) {
    b.Bit(0);  // adaptive_ref_pic_marking_mode_flag
  }
  b.SE(0);  // slice_qp_delta
}

void AddIdr(std::vector<uint8_t>& stream, unsigned pps, unsigned mb_count,
            const uint8_t* data, size_t size) {
  Bits b;
  SliceHeader(b, pps, 2, 0, 0, true, 0, 0);
  for (unsigned mb = 0; mb < mb_count; ++mb) {
    b.UE(25);  // I_PCM: a complete, independently decodable macroblock
    b.AlignZero();
    for (unsigned i = 0; i < 384; ++i)
      b.U(data[(static_cast<size_t>(mb) * 384 + i) % size], 8);
  }
  b.Finish();
  AddNal(stream, 0x65, b);
}

void AddP(std::vector<uint8_t>& stream, unsigned pps, unsigned frame_num,
          unsigned poc, unsigned mb_count) {
  Bits b;
  SliceHeader(b, pps, 0, frame_num, poc, false, 0, 0);
  b.UE(mb_count);  // one skipped P macroblock per position
  b.Finish();
  AddNal(stream, 0x41, b);
}

void AddB(std::vector<uint8_t>& stream, unsigned pps, unsigned frame_num,
          unsigned poc, unsigned mb_count, unsigned l0_minus1,
          unsigned l1_minus1, unsigned mb_type, unsigned ref_l0,
          unsigned ref_l1, int mv_x, int mv_y) {
  Bits b;
  SliceHeader(b, pps, 1, frame_num, poc, false, l0_minus1, l1_minus1);
  b.UE(0);        // mb_skip_run: decode the first MB as inter-coded
  b.UE(mb_type);  // B_L0_16x16 or B_L1_16x16
  if (mb_type == 1 && l0_minus1) b.UE(ref_l0);
  if (mb_type == 2 && l1_minus1) b.UE(ref_l1);
  b.SE(mv_x);
  b.SE(mv_y);
  b.UE(0);  // coded_block_pattern
  if (mb_count > 1) b.UE(mb_count - 1);
  b.Finish();
  AddNal(stream, 0x01, b);  // non-reference B picture
}

void Submit(ISVCDecoder* decoder, std::vector<uint8_t>& stream,
            unsigned timestamp) {
  // Terminate the final NAL exactly as a following Annex-B start code would.
  stream.push_back(0);
  stream.push_back(0);
  stream.push_back(0);
  stream.push_back(1);

  SBufferInfo info = {};
  info.uiInBsTimeStamp = timestamp;
  uint8_t* planes[3] = {NULL, NULL, NULL};
  decoder->DecodeFrame2(stream.data(), static_cast<int>(stream.size()),
                        planes, &info);
  decoder->DecodeFrame2(NULL, 0, planes, &info);
  stream.clear();
}

void ExploreCavlcB(const uint8_t* data, size_t size) {
  if (size < 8) return;

  // Each reference-count nibble retains its entire 0..15 range; reference
  // indices below use entire input bytes, including invalid values.
  const unsigned initial_refs = data[3] & 15;
  const unsigned reduced_refs = data[2] & 15;
  const unsigned width_mbs = 1 + (data[0] & 3);
  const unsigned height_mbs = 1 + (data[1] & 3);
  const unsigned mb_count = width_mbs * height_mbs;
  const unsigned l0_minus1 = data[0] & 3;
  const unsigned l1_minus1 = data[1] & 3;
  const unsigned mb_type = 1 + (data[6] & 1);
  const bool high_profile = (data[4] & 1) != 0;

  ISVCDecoder* decoder = NULL;
  if (WelsCreateDecoder(&decoder) != 0 || decoder == NULL) return;
  SDecodingParam params = {};
  params.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  params.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
  decoder->Initialize(&params);
  int level = static_cast<int>(WELS_LOG_QUIET);
  decoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &level);

  std::vector<uint8_t> stream;
  AddSps(stream, 0, initial_refs, width_mbs, height_mbs, high_profile);
  AddPps(stream, 0);
  AddIdr(stream, 0, mb_count, data, size);
  Submit(decoder, stream, 1);

  AddP(stream, 0, 1, 2, mb_count);
  Submit(decoder, stream, 2);

  AddB(stream, 0, 2, 1, mb_count, l0_minus1, l1_minus1, mb_type,
       data[0], data[1], data[0], data[1]);
  Submit(decoder, stream, 3);

  AddP(stream, 0, 2, 4, mb_count);
  Submit(decoder, stream, 4);

  AddB(stream, 0, 3, 3, mb_count, l0_minus1, l1_minus1, mb_type,
       data[0], data[1], data[0], data[1]);
  Submit(decoder, stream, 5);

  // Keep the dimensions fixed while changing the SPS reference count, so
  // access-unit construction can request a picture-queue shrink.
  AddSps(stream, 1, reduced_refs, width_mbs, height_mbs, high_profile);
  AddPps(stream, 1);
  AddIdr(stream, 1, mb_count, data, size);
  Submit(decoder, stream, 6);

  AddP(stream, 1, 1, 2, mb_count);
  Submit(decoder, stream, 7);

  AddB(stream, 1, 2, 1, mb_count, l0_minus1, l1_minus1, mb_type,
       data[0], data[1], data[0], data[1]);
  Submit(decoder, stream, 8);

  decoder->Uninitialize();
  WelsDestroyDecoder(decoder);
}

void ReplayOriginalMapping(const uint8_t* data, size_t size) {
  // Preserve the reference target's unmodified bytes, trailing start code,
  // NAL splitting, and DecodeFrameNoDelay calls for the recorded seed.
  std::unique_ptr<uint8_t[]> buffer(new uint8_t[size + 4]);
  memcpy(buffer.get(), data, size);
  const uint8_t start_code[4] = {0, 0, 0, 1};
  memcpy(buffer.get() + size, start_code, 4);

  ISVCDecoder* decoder = NULL;
  if (WelsCreateDecoder(&decoder) != 0 || decoder == NULL) return;
  SDecodingParam params = {};
  params.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  params.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
  decoder->Initialize(&params);
  int level = static_cast<int>(WELS_LOG_QUIET);
  decoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &level);

  SBufferInfo info = {};
  uint8_t* planes[3] = {NULL, NULL, NULL};
  size_t pos = 0;
  while (pos < size) {
    size_t length = 0;
    for (; length < size - pos; ++length) {
      const uint8_t* p = buffer.get() + pos + length;
      if (length > 0 && p[0] == 0 && p[1] == 0 &&
          ((p[2] == 0 && p[3] == 1) || p[2] == 1))
        break;
    }
    if (length == 0) break;
    if (length >= 4)
      decoder->DecodeFrameNoDelay(buffer.get() + pos,
                                  static_cast<int>(length), planes, &info);
    pos += length;
  }

  int end_of_stream = 1;
  decoder->SetOption(DECODER_OPTION_END_OF_STREAM, &end_of_stream);
  decoder->Uninitialize();
  WelsDestroyDecoder(decoder);
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size > 8192) return 0;
  ExploreCavlcB(data, size);
  ReplayOriginalMapping(data, size);
  return 0;
}