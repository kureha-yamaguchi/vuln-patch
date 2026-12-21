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
  unsigned count = 0;

  void bit(unsigned value) {
    pending = static_cast<uint8_t>((pending << 1) | (value & 1));
    if (++count == 8) {
      bytes.push_back(pending);
      pending = 0;
      count = 0;
    }
  }

  void fixed(uint32_t value, unsigned width) {
    for (unsigned i = width; i != 0; --i)
      bit(value >> (i - 1));
  }

  void ue(uint32_t value) {
    const uint32_t code = value + 1;
    unsigned width = 0;
    for (uint32_t n = code; n != 0; n >>= 1)
      ++width;
    for (unsigned i = 1; i < width; ++i)
      bit(0);
    fixed(code, width);
  }

  void se(int value) {
    ue(value <= 0 ? static_cast<uint32_t>(-2 * value)
                  : static_cast<uint32_t>(2 * value - 1));
  }

  void byte_align_zero() {
    while (count)
      bit(0);
  }

  void trailing_bits() {
    bit(1);
    byte_align_zero();
  }
};

void nal(std::vector<uint8_t>& out, uint8_t header, const Bits& rbsp) {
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

void sps(std::vector<uint8_t>& out, unsigned id, unsigned references) {
  Bits b;
  b.fixed(66, 8);  // Baseline profile: CAVLC.
  b.fixed(0, 8);
  b.fixed(30, 8);
  b.ue(id);
  b.ue(4);         // Eight-bit frame_num.
  b.ue(2);         // pic_order_cnt_type.
  b.ue(references);
  b.bit(0);        // gaps_in_frame_num_value_allowed_flag.
  b.ue(0);         // One macroblock wide.
  b.ue(0);         // One macroblock high.
  b.bit(1);        // frame_mbs_only_flag.
  b.bit(1);        // direct_8x8_inference_flag.
  b.bit(0);        // frame_cropping_flag.
  b.bit(0);        // vui_parameters_present_flag.
  b.trailing_bits();
  nal(out, 0x67, b);
}

void pps(std::vector<uint8_t>& out, unsigned id) {
  Bits b;
  b.ue(id);
  b.ue(id);
  b.bit(0);        // entropy_coding_mode_flag: CAVLC.
  b.bit(0);        // bottom_field_pic_order_in_frame_present_flag.
  b.ue(0);         // num_slice_groups_minus1.
  b.ue(0);         // num_ref_idx_l0_default_active_minus1.
  b.ue(0);         // num_ref_idx_l1_default_active_minus1.
  b.bit(0);        // weighted_pred_flag.
  b.fixed(0, 2);   // weighted_bipred_idc.
  b.se(0);         // pic_init_qp_minus26.
  b.se(0);         // pic_init_qs_minus26.
  b.se(0);         // chroma_qp_index_offset.
  b.bit(1);        // deblocking_filter_control_present_flag.
  b.bit(0);        // constrained_intra_pred_flag.
  b.bit(0);        // redundant_pic_cnt_present_flag.
  b.trailing_bits();
  nal(out, 0x68, b);
}

void idr_pcm(std::vector<uint8_t>& out, unsigned pps_id,
             const uint8_t* data, size_t size) {
  Bits b;
  b.ue(0);         // first_mb_in_slice.
  b.ue(2);         // I slice.
  b.ue(pps_id);
  b.fixed(0, 8);   // frame_num.
  b.ue(0);         // idr_pic_id.
  b.bit(0);        // no_output_of_prior_pics_flag.
  b.bit(0);        // long_term_reference_flag.
  b.se(0);         // slice_qp_delta.
  b.ue(1);         // disable_deblocking_filter_idc.
  b.ue(25);        // I_PCM macroblock.
  b.byte_align_zero();
  for (size_t i = 0; i < 384; ++i)
    b.fixed(data[i % size], 8);
  b.trailing_bits();
  nal(out, 0x65, b);
}

void p_slice(std::vector<uint8_t>& out, unsigned pps_id,
             uint8_t frame_num, uint8_t active_minus_one,
             uint8_t reference_index, int motion_x, int motion_y) {
  Bits b;
  b.ue(0);         // first_mb_in_slice.
  b.ue(0);         // P slice.
  b.ue(pps_id);
  b.fixed(frame_num, 8);
  b.bit(1);        // num_ref_idx_active_override_flag.
  b.ue(active_minus_one);
  b.bit(0);        // ref_pic_list_modification_flag_l0.
  b.bit(0);        // adaptive_ref_pic_marking_mode_flag.
  b.se(0);         // slice_qp_delta.
  b.ue(1);         // disable_deblocking_filter_idc.
  b.ue(0);         // mb_skip_run: decode the inter macroblock.
  b.ue(0);         // P_L0_16x16.
  if (active_minus_one != 0)
    b.ue(reference_index);
  b.se(motion_x);
  b.se(motion_y);
  b.ue(0);         // coded_block_pattern: no residual.
  b.trailing_bits();
  nal(out, 0x41, b);
}

void decode_nals(ISVCDecoder* decoder, const std::vector<uint8_t>& stream) {
  if (stream.empty())
    return;

  uint8_t* picture[3] = {nullptr, nullptr, nullptr};
  SBufferInfo info = {};
  decoder->DecodeFrameNoDelay(stream.data(), static_cast<int>(stream.size()),
                              picture, &info);
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 32 || size > 32768)
    return 0;

  // Parse only a constructed SPS, never a VCL NAL, through DecodeParser.
  // This exercises the separate public entry point without entering its
  // error-concealment path on malformed pictures.
  std::vector<uint8_t> parameter_set;
  sps(parameter_set, 1, data[2]);
  parameter_set.insert(parameter_set.end(), {0, 0, 0, 1});

  ISVCDecoder* parser = nullptr;
  if (WelsCreateDecoder(&parser) == 0 && parser != nullptr) {
    SDecodingParam params = {};
    params.bParseOnly = true;
    params.eEcActiveIdc = ERROR_CON_SLICE_COPY;
    params.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
    if (parser->Initialize(&params) == 0) {
      int level = static_cast<int>(WELS_LOG_QUIET);
      parser->SetOption(DECODER_OPTION_TRACE_LEVEL, &level);
      SParserBsInfo parsed = {};
      parser->DecodeParser(parameter_set.data(),
                           static_cast<int>(parameter_set.size()), &parsed);
      parser->Uninitialize();
    }
    WelsDestroyDecoder(parser);
  }

  ISVCDecoder* decoder = nullptr;
  if (WelsCreateDecoder(&decoder) != 0 || decoder == nullptr)
    return 0;

  SDecodingParam params = {};
  params.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  params.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
  if (decoder->Initialize(&params) != 0) {
    WelsDestroyDecoder(decoder);
    return 0;
  }
  int level = static_cast<int>(WELS_LOG_QUIET);
  decoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &level);

  // Preserve the reference target's exact bytes-to-API mapping for the PoC:
  // copy it unchanged, append a start code, and submit each original NAL
  // through DecodeFrameNoDelay.
  std::vector<uint8_t> input(data, data + size);
  input.insert(input.end(), {0, 0, 0, 1});
  size_t pos = 0;
  while (pos < size) {
    size_t length = 0;
    for (; length < size; ++length) {
      const size_t at = pos + length;
      if (at + 3 >= input.size())
        break;
      if (length != 0 && input[at] == 0 && input[at + 1] == 0 &&
          (input[at + 2] == 1 ||
           (input[at + 2] == 0 && input[at + 3] == 1)))
        break;
    }
    if (length == 0)
      break;
    if (length >= 4) {
      uint8_t* picture[3] = {nullptr, nullptr, nullptr};
      SBufferInfo info = {};
      decoder->DecodeFrameNoDelay(input.data() + pos,
                                  static_cast<int>(length), picture, &info);
    }
    pos += length;
  }

  // On a build that survives the anchor, establish decoded reference
  // pictures with a CAVLC IDR and inter-coded P macroblocks, then switch
  // SPS/PPS at the same resolution while changing the picture-queue target.
  // Reference count, active-list count, reference index, frame number and
  // motion differences retain their full fuzz-byte ranges.
  std::vector<uint8_t> stream;
  sps(stream, 0, 4);
  pps(stream, 0);
  idr_pcm(stream, 0, data, size);
  p_slice(stream, 0, 1, 0, 0, 0, 0);
  p_slice(stream, 0, 2, data[14], data[15],
          static_cast<int8_t>(data[20]), static_cast<int8_t>(data[21]));
  sps(stream, 1, data[2]);
  pps(stream, 1);
  p_slice(stream, 1, static_cast<uint8_t>(data[16] + 2),
          data[23], data[22], static_cast<int8_t>(data[24]),
          static_cast<int8_t>(data[25]));
  p_slice(stream, 1, static_cast<uint8_t>(data[16] + 3),
          data[14], data[15], static_cast<int8_t>(data[26]),
          static_cast<int8_t>(data[27]));
  stream.insert(stream.end(), {0, 0, 0, 1});
  decode_nals(decoder, stream);

  decoder->Uninitialize();
  WelsDestroyDecoder(decoder);
  return 0;
}