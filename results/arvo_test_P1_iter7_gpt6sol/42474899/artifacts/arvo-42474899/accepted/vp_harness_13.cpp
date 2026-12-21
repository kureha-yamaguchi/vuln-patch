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

namespace WelsDec {
// Declared in the supplied decoder call graph. Use the library's start-code
// recognizer to gate submissions rather than treating arbitrary bytes as NALs.
uint8_t* DetectStartCodePrefix(const uint8_t*, int32_t*, int32_t);
}

namespace {

struct Bits {
  std::vector<uint8_t> bytes;
  unsigned used = 0;

  void bit(unsigned value) {
    if (used == 0) bytes.push_back(0);
    bytes.back() |= static_cast<uint8_t>((value & 1u) << (7 - used));
    used = (used + 1) & 7u;
  }

  void number(unsigned value, unsigned count) {
    while (count) bit(value >> --count);
  }

  void ue(unsigned value) {
    uint64_t code = static_cast<uint64_t>(value) + 1;
    unsigned width = 0;
    for (uint64_t n = code; n; n >>= 1) ++width;
    for (unsigned i = 1; i < width; ++i) bit(0);
    for (unsigned i = width; i; --i)
      bit(static_cast<unsigned>(code >> (i - 1)));
  }

  void se(int value) {
    ue(value <= 0 ? static_cast<unsigned>(-2 * value)
                  : static_cast<unsigned>(2 * value - 1));
  }

  void trailing() {
    bit(1);
    while (used) bit(0);
  }

  void align_zero() {
    while (used) bit(0);
  }

  void align_one() {
    while (used) bit(1);
  }
};

void nal(std::vector<uint8_t>& stream, uint8_t header,
         const std::vector<uint8_t>& rbsp) {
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

void sps(std::vector<uint8_t>& stream, unsigned refs) {
  Bits b;
  b.number(100, 8); // High profile
  b.number(0, 8);
  b.number(10, 8);
  b.ue(0);           // seq_parameter_set_id
  b.ue(1);           // 4:2:0
  b.ue(0);           // bit_depth_luma_minus8
  b.ue(0);           // bit_depth_chroma_minus8
  b.bit(0);          // qpprime_y_zero_transform_bypass_flag
  b.bit(0);          // seq_scaling_matrix_present_flag
  b.ue(4);           // Eight-bit frame_num
  b.ue(0);           // pic_order_cnt_type
  b.ue(4);           // Eight-bit pic_order_cnt_lsb
  b.ue(refs);        // Fuzz-controlled queue capacity, not capped at 16
  b.bit(1);          // gaps_in_frame_num_value_allowed_flag
  b.ue(0);           // One macroblock wide
  b.ue(0);           // One macroblock high
  b.bit(1);          // frame_mbs_only_flag
  b.bit(1);          // direct_8x8_inference_flag
  b.bit(0);          // frame_cropping_flag
  b.bit(0);          // vui_parameters_present_flag
  b.trailing();
  nal(stream, 0x67, b.bytes);
}

void pps(std::vector<uint8_t>& stream, unsigned id, bool cabac) {
  Bits b;
  b.ue(id);
  b.ue(0);           // SPS 0
  b.bit(cabac);
  b.bit(0);          // bottom_field_pic_order_in_frame_present_flag
  b.ue(0);           // num_slice_groups_minus1
  b.ue(0);           // num_ref_idx_l0_default_active_minus1
  b.ue(0);           // num_ref_idx_l1_default_active_minus1
  b.bit(0);          // weighted_pred_flag
  b.number(0, 2);    // weighted_bipred_idc
  b.se(0);           // pic_init_qp_minus26
  b.se(0);           // pic_init_qs_minus26
  b.se(0);           // chroma_qp_index_offset
  b.bit(0);          // deblocking_filter_control_present_flag
  b.bit(0);          // constrained_intra_pred_flag
  b.bit(0);          // redundant_pic_cnt_present_flag
  b.trailing();
  nal(stream, 0x68, b.bytes);
}

void idr_pcm(std::vector<uint8_t>& stream,
             const uint8_t* data, size_t size) {
  Bits b;
  b.ue(0);           // first_mb_in_slice
  b.ue(2);           // I slice
  b.ue(0);           // CAVLC PPS
  b.number(0, 8);    // frame_num
  b.ue(0);           // idr_pic_id
  b.number(0, 8);    // pic_order_cnt_lsb
  b.bit(0);          // no_output_of_prior_pics_flag
  b.bit(0);          // long_term_reference_flag
  b.se(0);           // slice_qp_delta
  b.ue(25);          // I_PCM macroblock
  b.align_zero();

  // One 16x16 Y macroblock and two 8x8 chroma blocks.
  for (size_t i = 0; i < 384; ++i)
    b.bytes.push_back(size ? data[i % size] : 0);
  b.bytes.push_back(0x80); // rbsp_trailing_bits
  nal(stream, 0x65, b.bytes);
}

void p_skip(std::vector<uint8_t>& stream, uint8_t poc) {
  Bits b;
  b.ue(0);
  b.ue(0);           // P slice
  b.ue(0);           // CAVLC PPS
  b.number(1, 8);    // frame_num
  b.number(poc, 8);
  b.bit(0);          // num_ref_idx_active_override_flag
  b.bit(0);          // ref_pic_list_modification_flag_l0
  b.bit(0);          // adaptive_ref_pic_marking_mode_flag
  b.se(0);           // slice_qp_delta
  b.ue(1);           // Skip the sole macroblock
  b.trailing();
  nal(stream, 0x41, b.bytes);
}

void cabac_b(std::vector<uint8_t>& stream, const uint8_t* data,
             size_t size, uint8_t poc) {
  Bits b;
  b.ue(0);
  b.ue(1);           // B slice
  b.ue(1);           // CABAC PPS
  b.number(2, 8);    // frame_num
  b.number(poc, 8);
  b.bit(size > 5 ? data[5] : 0); // direct_spatial_mv_pred_flag
  b.bit(0);          // num_ref_idx_active_override_flag
  b.bit(0);          // ref_pic_list_modification_flag_l0
  b.bit(0);          // ref_pic_list_modification_flag_l1
  b.ue(size > 6 ? data[6] : 0); // cabac_init_idc: preserve invalid values
  b.se(0);           // slice_qp_delta
  b.align_one();     // cabac_alignment_one_bit

  // The unmodified fuzz bytes supply the CABAC-coded B macroblock decisions.
  // Padding lets the arithmetic decoder read ahead without harness OOB reads.
  for (size_t i = 0; i < size; ++i) b.bytes.push_back(data[i]);
  b.bytes.insert(b.bytes.end(), 32, 0);
  nal(stream, 0x01, b.bytes);
}

std::vector<uint8_t> make_cabac_sequence(const uint8_t* data, size_t size) {
  std::vector<uint8_t> stream;
  const unsigned first_refs = 1u + (size > 2 ? data[2] : 0u);
  const unsigned second_refs = 1u + (size ? data[0] : 0u);
  const uint8_t p_poc = size > 3 ? data[3] : 2;
  const uint8_t b_poc = size > 4 ? data[4] : 1;

  sps(stream, first_refs);
  pps(stream, 0, false);
  pps(stream, 1, true);
  idr_pcm(stream, data, size);
  p_skip(stream, p_poc);
  cabac_b(stream, data, size, b_poc);

  // Same dimensions, different fuzz-controlled reference capacity.
  sps(stream, second_refs);
  pps(stream, 0, false);
  pps(stream, 1, true);
  idr_pcm(stream, data, size);
  p_skip(stream, static_cast<uint8_t>(p_poc + 2));
  cabac_b(stream, data, size, static_cast<uint8_t>(b_poc + 2));
  return stream;
}

ISVCDecoder* create_decoder() {
  ISVCDecoder* decoder = NULL;
  SDecodingParam param = {0};
  param.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  param.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
  if (WelsCreateDecoder(&decoder) != 0 || !decoder) return NULL;
  if (decoder->Initialize(&param) != 0) {
    WelsDestroyDecoder(decoder);
    return NULL;
  }
  int level = static_cast<int>(WELS_LOG_QUIET);
  decoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &level);
  return decoder;
}

void destroy_decoder(ISVCDecoder* decoder) {
  decoder->Uninitialize();
  WelsDestroyDecoder(decoder);
}

void submit_nals(ISVCDecoder* decoder, const uint8_t* bytes, size_t size,
                 bool recorded_mapping) {
  if (size > 4096) return;

  std::unique_ptr<uint8_t[]> buffer(new uint8_t[size + 4]);
  memcpy(buffer.get(), bytes, size);
  const uint8_t end_code[4] = {0, 0, 0, 1};
  memcpy(buffer.get() + size, end_code, 4);

  uint8_t* output[3] = {NULL, NULL, NULL};
  SBufferInfo info;
  memset(&info, 0, sizeof(info));

  size_t pos = 0;
  while (pos < size) {
    size_t length = 0;
    // Preserve the reference target's per-NAL, unmodified-byte submissions.
    while (length < size - pos) {
      const uint8_t* p = buffer.get() + pos + length;
      if (length &&
          ((p[0] == 0 && p[1] == 0 && p[2] == 0 && p[3] == 1) ||
           (p[0] == 0 && p[1] == 0 && p[2] == 1)))
        break;
      ++length;
    }
    if (length == 0) break;
    if (length >= 4) {
      int32_t offset = 0;
      // This library parser determines whether the candidate is submitted.
      if (WelsDec::DetectStartCodePrefix(
              buffer.get() + pos, &offset, static_cast<int32_t>(length))) {
        if (recorded_mapping)
          decoder->DecodeFrameNoDelay(buffer.get() + pos,
                                      static_cast<int>(length), output, &info);
        else
          decoder->DecodeFrame2(buffer.get() + pos,
                                static_cast<int>(length), output, &info);
      }
    }
    pos += length;
  }
  if (!recorded_mapping) decoder->DecodeFrame2(NULL, 0, output, &info);
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size > 2048) return 0;

  const std::vector<uint8_t> cabac = make_cabac_sequence(data, size);

  // Exercise the constructed CABAC path before the recorded PoC can hit its
  // original crash. Keep its history separate so it cannot invalidate the
  // PoC's established bytes-to-decoder mapping.
  if (ISVCDecoder* prelude = create_decoder()) {
    submit_nals(prelude, cabac.data(), cabac.size(), false);
    destroy_decoder(prelude);
  }

  if (ISVCDecoder* decoder = create_decoder()) {
    submit_nals(decoder, data, size, true);
    // On a checkout where the original crash is absent, test CABAC B slices
    // against the picture-queue state established by the fuzzed input too.
    submit_nals(decoder, cabac.data(), cabac.size(), false);
    destroy_decoder(decoder);
  }
  return 0;
}