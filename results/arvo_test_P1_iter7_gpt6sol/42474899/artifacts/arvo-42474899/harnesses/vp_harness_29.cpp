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

#include <climits>
#include <vector>

namespace {

struct Bits {
  std::vector<uint8_t> bytes;
  unsigned used = 0;

  void bit(unsigned value) {
    if (used == 0) bytes.push_back(0);
    bytes.back() |= static_cast<uint8_t>((value & 1u) << (7 - used));
    used = (used + 1) & 7u;
  }

  void fixed(unsigned value, unsigned count) {
    while (count) bit(value >> --count);
  }

  void ue(unsigned value) {
    unsigned code = value + 1;
    unsigned width = 0;
    for (unsigned n = code; n; n >>= 1) ++width;
    for (unsigned i = 1; i < width; ++i) bit(0);
    fixed(code, width);
  }

  void trailing() {
    bit(1);
    while (used) bit(0);
  }
};

std::vector<uint8_t> Nal(uint8_t header, const Bits& rbsp) {
  std::vector<uint8_t> out = {0, 0, 0, 1, header};
  unsigned zeros = 0;
  for (uint8_t byte : rbsp.bytes) {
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
  b.fixed(66, 8);       // Baseline profile
  b.fixed(0, 8);        // Constraint flags
  b.fixed(10, 8);       // Level
  b.ue(id);
  b.ue(0);              // log2_max_frame_num_minus4
  b.ue(2);              // pic_order_cnt_type
  b.ue(refs);           // Unclamped fuzz-controlled max_num_ref_frames
  b.bit(0);             // gaps_in_frame_num_value_allowed_flag
  b.ue(0);              // One macroblock wide
  b.ue(0);              // One macroblock high
  b.bit(1);             // frame_mbs_only_flag
  b.bit(1);             // direct_8x8_inference_flag
  b.bit(0);             // frame_cropping_flag
  b.bit(0);             // vui_parameters_present_flag
  b.trailing();
  return Nal(0x67, b);
}

std::vector<uint8_t> Pps(unsigned id) {
  Bits b;
  b.ue(id);
  b.ue(id);             // Refer to the corresponding SPS
  b.bit(0);             // CAVLC
  b.bit(0);             // bottom_field_pic_order_in_frame_present_flag
  b.ue(0);              // num_slice_groups_minus1
  b.ue(0);              // num_ref_idx_l0_default_active_minus1
  b.ue(0);              // num_ref_idx_l1_default_active_minus1
  b.bit(0);             // weighted_pred_flag
  b.fixed(0, 2);        // weighted_bipred_idc
  b.ue(0);              // pic_init_qp_minus26, signed zero
  b.ue(0);              // pic_init_qs_minus26, signed zero
  b.ue(0);              // chroma_qp_index_offset, signed zero
  b.bit(0);             // deblocking_filter_control_present_flag
  b.bit(0);             // constrained_intra_pred_flag
  b.bit(0);             // redundant_pic_cnt_present_flag
  b.trailing();
  return Nal(0x68, b);
}

std::vector<uint8_t> Idr(unsigned pps_id, const uint8_t* data,
                         size_t size, size_t offset) {
  Bits b;
  b.ue(0);              // first_mb_in_slice
  b.ue(2);              // I slice
  b.ue(pps_id);
  b.fixed(0, 4);        // frame_num
  b.ue(0);              // idr_pic_id
  b.bit(0);             // no_output_of_prior_pics_flag
  b.bit(0);             // long_term_reference_flag
  b.ue(0);              // slice_qp_delta, signed zero
  b.ue(25);             // I_PCM macroblock
  while (b.used) b.bit(0);

  // One 4:2:0 I_PCM macroblock. Its pixels are fuzz-controlled without
  // changing the original input used by the anchor below.
  for (size_t i = 0; i < 384; ++i)
    b.fixed(data[(offset + i) % size], 8);
  b.trailing();
  return Nal(0x65, b);
}

std::vector<uint8_t> PSkip(unsigned pps_id) {
  Bits b;
  b.ue(0);              // first_mb_in_slice
  b.ue(0);              // P slice
  b.ue(pps_id);
  b.fixed(1, 4);        // frame_num
  b.bit(0);             // num_ref_idx_active_override_flag
  b.bit(0);             // ref_pic_list_reordering_flag_l0
  b.bit(0);             // adaptive_ref_pic_marking_mode_flag
  b.ue(0);              // slice_qp_delta, signed zero
  b.ue(1);              // Skip the sole macroblock using the reference
  b.trailing();
  return Nal(0x41, b);
}

void Submit(ISVCDecoder* decoder, const std::vector<uint8_t>& nal,
            uint8_t** planes, SBufferInfo* info) {
  memset(info, 0, sizeof(*info));
  decoder->DecodeFrame2(nal.data(), static_cast<int>(nal.size()),
                        planes, info);
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 4 || size > (1u << 20) || size > static_cast<size_t>(INT_MAX - 4))
    return 0;

  int trace_level = static_cast<int>(WELS_LOG_QUIET);

  // Exercise explicit DecodeFrame2 submissions and end-of-stream completion
  // before the anchored call. Successive in-band SPSs request different,
  // fuzz-controlled reference capacities at the same resolution.
  ISVCDecoder* chunked = NULL;
  if (WelsCreateDecoder(&chunked) == 0 && chunked != NULL) {
    SDecodingParam param = {0};
    param.eEcActiveIdc = ERROR_CON_DISABLE;
    param.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
    if (chunked->Initialize(&param) == 0) {
      chunked->SetOption(DECODER_OPTION_TRACE_LEVEL, &trace_level);
      uint8_t* planes[3] = {NULL, NULL, NULL};
      SBufferInfo info = {0};

      Submit(chunked, Sps(0, data[2]), planes, &info);
      Submit(chunked, Pps(0), planes, &info);
      Submit(chunked, Idr(0, data, size, 4), planes, &info);
      if (data[2] != 0)
        Submit(chunked, PSkip(0), planes, &info);

      Submit(chunked, Sps(1, data[0]), planes, &info);
      Submit(chunked, Pps(1), planes, &info);
      Submit(chunked, Idr(1, data, size, 5), planes, &info);

      memset(&info, 0, sizeof(info));
      chunked->DecodeFrame2(NULL, 0, planes, &info);
      chunked->Uninitialize();
    }
    WelsDestroyDecoder(chunked);
  }

  // Preserve the reference harness's exact PoC-to-NAL mapping and decoder
  // settings. In particular, do not consume a control prefix from data.
  std::unique_ptr<uint8_t[]> buffer(new uint8_t[size + 4]);
  memcpy(buffer.get(), data, size);
  const uint8_t terminator[4] = {0, 0, 0, 1};
  memcpy(buffer.get() + size, terminator, sizeof(terminator));

  ISVCDecoder* decoder = NULL;
  if (WelsCreateDecoder(&decoder) != 0 || decoder == NULL)
    return 0;

  SDecodingParam param = {0};
  param.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  param.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
  if (decoder->Initialize(&param) == 0) {
    decoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &trace_level);
    uint8_t* planes[3] = {NULL, NULL, NULL};
    SBufferInfo info = {0};

    size_t pos = 0;
    while (pos < size) {
      size_t length = 0;
      for (; length < size - pos; ++length) {
        const uint8_t* p = buffer.get() + pos + length;
        if (length > 0 && p[0] == 0 && p[1] == 0 &&
            (p[2] == 1 || (p[2] == 0 && p[3] == 1)))
          break;
      }

      if (length == 0)
        break;
      if (length >= 4) {
        decoder->DecodeFrameNoDelay(buffer.get() + pos,
                                    static_cast<int>(length),
                                    planes, &info);
      }
      pos += length;
    }

    int32_t end_of_stream = 1;
    decoder->SetOption(DECODER_OPTION_END_OF_STREAM, &end_of_stream);
    decoder->Uninitialize();
  }
  WelsDestroyDecoder(decoder);
  return 0;
}