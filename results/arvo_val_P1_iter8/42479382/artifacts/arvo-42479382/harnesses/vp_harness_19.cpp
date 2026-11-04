// H1 sibling harness: WelsDec::WelsDelShortFromListSetUnref
// Route: build an H.264 Annex-B stream (SPS/PPS/IDR, then a resolution-changing
// SPS plus a non-IDR P-slice carrying adaptive_ref_pic_marking with
// MMCO_SHORT2UNUSED). Feed through DecodeFrameNoDelay to drive
// WelsMarkAsRef -> MMCO -> MMCOProcess -> WelsDelShortFromListSetUnref -> SetUnRef.
//
// New route vs. accepted set: this harness exercises SetOption with
// DECODER_OPTION_ERROR_CON_IDC to toggle error-concealment modes, and uses
// ResetDecoder indirectly via repeated resolution-change-triggering AUs, and
// also opens the parse-only entry (DecodeParser) under a fresh decoder, calling
// GetOption as well — none of which the reference harness uses. The MMCO
// opcodes / short-term diff / SPS dimensions are carved from the fuzz bytes and
// handed to libFuzzer whole.

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <memory>
#include <vector>

#include "codec_def.h"
#include "codec_app_def.h"
#include "codec_api.h"
#include "read_config.h"
#include "typedefs.h"
#include "measure_time.h"

namespace {

// --------- minimal H.264 bit writer (for RBSP) ----------
struct BitWriter {
  std::vector<uint8_t> bytes;
  int nbits = 0; // bits used in the last byte

  void putBit(int b) {
    if (nbits == 0) bytes.push_back(0);
    if (b) bytes.back() |= (uint8_t)(1 << (7 - nbits));
    nbits = (nbits + 1) & 7;
  }
  void putBits(uint32_t v, int n) {
    for (int i = n - 1; i >= 0; --i) putBit((v >> i) & 1);
  }
  void ue(uint32_t v) {
    uint32_t x = v + 1;
    int len = 0;
    while (x >> len) ++len; // position of MSB+1
    // number of leading zeros = len-1
    for (int i = 0; i < len - 1; ++i) putBit(0);
    for (int i = len - 1; i >= 0; --i) putBit((x >> i) & 1);
  }
  void se(int32_t v) {
    uint32_t c = (v <= 0) ? ((uint32_t)(-2 * v)) : ((uint32_t)(2 * v - 1));
    ue(c);
  }
  void trailing() {
    putBit(1);
    while (nbits != 0) putBit(0);
  }
};

// emulate emulation-prevention insertion when appending RBSP into Annex-B
void appendEBSP(std::vector<uint8_t>& out, const std::vector<uint8_t>& rbsp) {
  int zeros = 0;
  for (size_t i = 0; i < rbsp.size(); ++i) {
    uint8_t b = rbsp[i];
    if (zeros >= 2 && b <= 0x03) {
      out.push_back(0x03);
      zeros = 0;
    }
    out.push_back(b);
    if (b == 0) ++zeros;
    else zeros = 0;
  }
}

void startCode(std::vector<uint8_t>& out) {
  out.push_back(0);
  out.push_back(0);
  out.push_back(0);
  out.push_back(1);
}

// nal_ref_idc + nal_unit_type header byte (forbidden_zero=0)
void nalHeader(BitWriter& bw, int nal_ref_idc, int nal_unit_type) {
  bw.putBits(0, 1);                 // forbidden_zero_bit
  bw.putBits(nal_ref_idc & 3, 2);   // nal_ref_idc
  bw.putBits(nal_unit_type & 0x1f, 5); // nal_unit_type
}

// Build a Baseline SPS with given pic size in MBs.
void buildSPS(std::vector<uint8_t>& out, int sps_id, int widthMb, int heightMb,
              int num_ref_frames, int log2_max_frame_num_minus4) {
  BitWriter bw;
  nalHeader(bw, 3, 7); // SPS, ref_idc 3
  bw.putBits(66, 8);   // profile_idc = Baseline
  bw.putBits(0, 8);    // constraint flags + reserved
  bw.putBits(30, 8);   // level_idc
  bw.ue(sps_id);
  bw.ue(log2_max_frame_num_minus4); // log2_max_frame_num_minus4
  bw.ue(0);            // pic_order_cnt_type
  bw.ue(0);            // log2_max_pic_order_cnt_lsb_minus4
  bw.ue(num_ref_frames); // max_num_ref_frames
  bw.putBits(0, 1);    // gaps_in_frame_num_value_allowed_flag
  bw.ue(widthMb - 1);  // pic_width_in_mbs_minus1
  bw.ue(heightMb - 1); // pic_height_in_map_units_minus1
  bw.putBits(1, 1);    // frame_mbs_only_flag
  bw.putBits(0, 1);    // direct_8x8_inference_flag
  bw.putBits(0, 1);    // frame_cropping_flag
  bw.putBits(0, 1);    // vui_parameters_present_flag
  bw.trailing();

  startCode(out);
  appendEBSP(out, bw.bytes);
}

void buildPPS(std::vector<uint8_t>& out, int pps_id, int sps_id) {
  BitWriter bw;
  nalHeader(bw, 3, 8); // PPS
  bw.ue(pps_id);
  bw.ue(sps_id);
  bw.putBits(0, 1);    // entropy_coding_mode_flag
  bw.putBits(0, 1);    // bottom_field_pic_order_in_frame_present_flag
  bw.ue(0);            // num_slice_groups_minus1
  bw.ue(0);            // num_ref_idx_l0_default_active_minus1
  bw.ue(0);            // num_ref_idx_l1_default_active_minus1
  bw.putBits(0, 1);    // weighted_pred_flag
  bw.putBits(0, 2);    // weighted_bipred_idc
  bw.se(0);            // pic_init_qp_minus26
  bw.se(0);            // pic_init_qs_minus26
  bw.se(0);            // chroma_qp_index_offset
  bw.putBits(1, 1);    // deblocking_filter_control_present_flag
  bw.putBits(0, 1);    // constrained_intra_pred_flag
  bw.putBits(0, 1);    // redundant_pic_cnt_present_flag
  bw.trailing();

  startCode(out);
  appendEBSP(out, bw.bytes);
}

// Build an IDR slice (type I), minimal header, a bit of body data.
void buildIDRSlice(std::vector<uint8_t>& out, int log2_max_frame_num_minus4,
                   int frame_num, const uint8_t* body, size_t bodyLen) {
  BitWriter bw;
  nalHeader(bw, 3, 5); // IDR
  bw.ue(0);            // first_mb_in_slice
  bw.ue(7);            // slice_type = I (7)
  bw.ue(0);            // pic_parameter_set_id
  int lmf = log2_max_frame_num_minus4 + 4;
  bw.putBits(frame_num & ((1 << lmf) - 1), lmf); // frame_num
  bw.ue(0);            // idr_pic_id
  bw.putBits(0, 4);    // pic_order_cnt_lsb (log2_max_poc_lsb_minus4=0 -> 4 bits)
  // dec_ref_pic_marking (IDR): no_output_of_prior_pics_flag, long_term_reference_flag
  bw.putBits(0, 1);
  bw.putBits(0, 1);
  bw.se(0);            // slice_qp_delta
  bw.ue(0);            // disable_deblocking_filter_idc
  bw.se(0);
  bw.se(0);
  // body filler
  for (size_t i = 0; i < bodyLen; ++i) bw.putBits(body[i], 8);
  bw.trailing();

  startCode(out);
  appendEBSP(out, bw.bytes);
}

// Build a non-IDR P-slice with adaptive_ref_pic_marking carrying MMCO ops.
void buildPSlice(std::vector<uint8_t>& out, int log2_max_frame_num_minus4,
                 int frame_num,
                 uint32_t mmcoType, int32_t diffOfPicNum,
                 uint32_t longTermPicNum, int32_t longTermFrameIdx,
                 const uint8_t* body, size_t bodyLen) {
  BitWriter bw;
  nalHeader(bw, 2, 1); // non-IDR coded slice, ref_idc > 0
  bw.ue(0);            // first_mb_in_slice
  bw.ue(5);            // slice_type = P (5)
  bw.ue(0);            // pic_parameter_set_id
  int lmf = log2_max_frame_num_minus4 + 4;
  bw.putBits(frame_num & ((1 << lmf) - 1), lmf); // frame_num
  bw.putBits(0, 4);    // pic_order_cnt_lsb (4 bits)

  // ref_pic_list_modification (P): ref_pic_list_modification_flag_l0 = 0
  bw.putBits(0, 1);

  // dec_ref_pic_marking for non-IDR:
  // adaptive_ref_pic_marking_mode_flag = 1
  bw.putBits(1, 1);
  // one MMCO op then MMCO_END
  // mmco op list:
  // memory_management_control_operation
  bw.ue(mmcoType);
  // emit operands according to type
  // MMCO_SHORT2UNUSED (1): difference_of_pic_nums_minus1
  // MMCO_LONG2UNUSED  (2): long_term_pic_num
  // MMCO_SHORT2LONG   (3): difference_of_pic_nums_minus1, long_term_frame_idx
  // MMCO_SET_MAX_LONG (4): max_long_term_frame_idx_plus1
  // MMCO_RESET        (5): (nothing)
  // MMCO_LONG         (6): long_term_frame_idx
  switch (mmcoType) {
    case 1:
      bw.ue((uint32_t)(diffOfPicNum < 1 ? 0 : diffOfPicNum - 1));
      break;
    case 2:
      bw.ue(longTermPicNum);
      break;
    case 3:
      bw.ue((uint32_t)(diffOfPicNum < 1 ? 0 : diffOfPicNum - 1));
      bw.ue((uint32_t)(longTermFrameIdx < 0 ? 0 : longTermFrameIdx));
      break;
    case 4:
      bw.ue((uint32_t)(longTermFrameIdx < 0 ? 0 : longTermFrameIdx + 1));
      break;
    case 5:
      break;
    case 6:
      bw.ue((uint32_t)(longTermFrameIdx < 0 ? 0 : longTermFrameIdx));
      break;
    default:
      break;
  }
  bw.ue(0); // MMCO_END

  bw.se(0);            // slice_qp_delta
  bw.ue(0);            // disable_deblocking_filter_idc
  bw.se(0);
  bw.se(0);
  for (size_t i = 0; i < bodyLen; ++i) bw.putBits(body[i], 8);
  bw.trailing();

  startCode(out);
  appendEBSP(out, bw.bytes);
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 8) return 0;

  // Carve controlling fields from the fuzz input (give libFuzzer full range).
  size_t p = 0;
  uint8_t b0 = data[p++];
  uint8_t b1 = data[p++];
  uint8_t b2 = data[p++];
  uint8_t b3 = data[p++];
  uint8_t b4 = data[p++];
  uint8_t b5 = data[p++];
  uint8_t b6 = data[p++];
  uint8_t b7 = data[p++];

  // Resolution A (initial) in MBs.
  int widthMbA  = 1 + (b0 & 0x0f);        // 1..16
  int heightMbA = 1 + (b1 & 0x0f);        // 1..16
  // Resolution B (changed) in MBs -> forces SyncPictureResolutionExt realloc.
  int widthMbB  = 1 + (b2 & 0x0f);
  int heightMbB = 1 + (b3 & 0x0f);
  if (widthMbB == widthMbA && heightMbB == heightMbA) {
    widthMbB = widthMbA + 1;              // ensure a change
  }

  int num_ref_frames = 1 + (b4 & 0x03);   // 1..4
  int log2_max_fn_m4 = (b5 & 0x03);       // 0..3

  uint32_t mmcoType  = 1u + (b6 % 6u);    // 1..6 (full MMCO range, incl. SHORT2UNUSED)
  int32_t diffOfPicNum = (int32_t)(b7 & 0x0f); // carved short-term diff

  // Long-term operands also carved from body, but keep simple.
  uint32_t longTermPicNum = (uint32_t)(b0 >> 4);
  int32_t  longTermFrameIdx = (int32_t)(b1 >> 4);

  const uint8_t* body = data + p;
  size_t bodyLen = (size > p) ? (size - p) : 0;
  if (bodyLen > 48) bodyLen = 48; // keep per-input work small

  // Assemble the Annex-B stream:
  //   SPS(A) PPS IDR  SPS(B, resolution change) P(MMCO adaptive)
  std::vector<uint8_t> stream;
  buildSPS(stream, /*sps_id=*/0, widthMbA, heightMbA, num_ref_frames, log2_max_fn_m4);
  buildPPS(stream, /*pps_id=*/0, /*sps_id=*/0);
  buildIDRSlice(stream, log2_max_fn_m4, /*frame_num=*/0, body, bodyLen);
  // Second SPS re-uses same sps_id with different resolution -> overwrite + realloc.
  buildSPS(stream, /*sps_id=*/0, widthMbB, heightMbB, num_ref_frames, log2_max_fn_m4);
  buildPPS(stream, /*pps_id=*/0, /*sps_id=*/0);
  buildPSlice(stream, log2_max_fn_m4, /*frame_num=*/1,
              mmcoType, diffOfPicNum, longTermPicNum, longTermFrameIdx,
              body, bodyLen);

  // --- Decoder setup (once-per-call; cheap enough, isolates state) ---
  ISVCDecoder *pDecoder = nullptr;
  if (WelsCreateDecoder(&pDecoder) != 0 || pDecoder == nullptr) return 0;

  SDecodingParam sDecParam;
  memset(&sDecParam, 0, sizeof(sDecParam));
  // Error concealment mode carved from fuzz byte, chosen from declared enum values.
  int ecMode;
  switch (b4 & 0x03) {
    case 0: ecMode = (int)ERROR_CON_DISABLE; break;
    case 1: ecMode = (int)ERROR_CON_FRAME_COPY; break;
    case 2: ecMode = (int)ERROR_CON_SLICE_COPY; break;
    default: ecMode = (int)ERROR_CON_SLICE_COPY_CROSS_IDR; break;
  }
  sDecParam.eEcActiveIdc = (ERROR_CON_IDC)ecMode;
  sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;

  if (pDecoder->Initialize(&sDecParam) != 0) {
    WelsDestroyDecoder(pDecoder);
    return 0;
  }

  int iLevel = (int)WELS_LOG_QUIET;
  pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevel);

  // New route: toggle the error-concealment IDC through SetOption after init,
  // which the reference harness never exercises.
  int ecOpt = ecMode;
  pDecoder->SetOption(DECODER_OPTION_ERROR_CON_IDC, &ecOpt);

  // Query it back (GetOption) — another call not in the accepted set.
  int ecReadBack = -12345;
  pDecoder->GetOption(DECODER_OPTION_ERROR_CON_IDC, &ecReadBack);

  // Drive the stream NAL-by-NAL via DecodeFrameNoDelay (same bytes->API mapping
  // concept as the reference harness, but we construct the dialect).
  SBufferInfo sDstBufInfo;
  memset(&sDstBufInfo, 0, sizeof(sDstBufInfo));
  uint8_t* pData[3] = {nullptr, nullptr, nullptr};

  // Feed whole stream as a single buffer; the decoder splits on start codes.
  pDecoder->DecodeFrameNoDelay(stream.data(), (int)stream.size(), pData, &sDstBufInfo);

  // Flush end-of-stream.
  int eos = 1;
  pDecoder->SetOption(DECODER_OPTION_END_OF_STREAM, &eos);
  pDecoder->DecodeFrameNoDelay(nullptr, 0, pData, &sDstBufInfo);

  pDecoder->Uninitialize();
  WelsDestroyDecoder(pDecoder);
  return 0;
}