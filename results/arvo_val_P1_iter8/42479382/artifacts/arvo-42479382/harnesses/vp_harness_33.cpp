// Sibling-bug harness for H3: WelsDec::SlidingWindow
//
// Root cause: ref-list SPicture pointers go stale when a resolution change
// triggers SyncPictureResolutionExt -> WelsRequestMem -> DestroyPicBuff ->
// FreePicture, yet the DPB short/long ref lists still hold pointers to the
// freed buffers. SetUnRef later writes through a dangling pointer.
//
// This harness drives the NON-ADAPTIVE (sliding-window) ref-marking branch:
// WelsMarkAsRef -> SlidingWindow -> SetUnRef on the oldest short-term ref,
// where that oldest short-term ref may be a buffer freed by a previous
// resolution-changing SPS. We fill the DPB with several short-term ref frames
// (nal_ref_idc > 0, adaptive_ref_pic_marking_mode_flag = 0), change the SPS
// resolution mid-stream, then decode one more ref P-slice to force eviction.
//
// New route vs. accepted set:
//   * Drives a synthetic multi-AU H.264 Annex-B container built IN the harness,
//     parameterised by fuzzer-owned num_ref_frames and resolution dimensions.
//   * Calls DecoderConfigType / SetOption with DECODER_OPTION_ERROR_CON_IDC to
//     toggle error-concealment modes (ERROR_CON_DISABLE vs enabled) per input,
//     exercising the eEcActiveIdc branch of WelsMarkAsRef that the sliding
//     window fallback depends on -- an option path not yet exercised.
//   * Uses GetOption(DECODER_OPTION_FRAME_NUM) as a real post-decode call.
//
// We do NOT clamp num_ref_frames / dimensions to "safe" values -- the fuzzer
// owns them so it can discover the resolution delta that strands a short-term
// ref inside the sliding-window eviction.

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "codec_def.h"
#include "codec_app_def.h"
#include "codec_api.h"
#include "read_config.h"
#include "typedefs.h"
#include "measure_time.h"

namespace {

// --- Minimal Exp-Golomb / bit writer for synthesising SPS/PPS/slice NALs ---
struct BitWriter {
  std::vector<uint8_t> buf;
  uint8_t cur = 0;
  int nbits = 0;

  void putBit(uint32_t b) {
    cur = (uint8_t)((cur << 1) | (b & 1));
    if (++nbits == 8) {
      buf.push_back(cur);
      cur = 0;
      nbits = 0;
    }
  }
  void putBits(uint32_t v, int n) {
    for (int i = n - 1; i >= 0; --i) putBit((v >> i) & 1);
  }
  void ue(uint32_t v) {
    uint32_t x = v + 1;
    int len = 0;
    while (x >> len) ++len;
    for (int i = 0; i < len - 1; ++i) putBit(0);
    for (int i = len - 1; i >= 0; --i) putBit((x >> i) & 1);
  }
  void se(int32_t v) {
    uint32_t mapped = (v <= 0) ? ((uint32_t)(-2 * v)) : ((uint32_t)(2 * v - 1));
    ue(mapped);
  }
  void rbspTrailing() {
    putBit(1);
    while (nbits != 0) putBit(0);
  }
  std::vector<uint8_t> take() {
    if (nbits != 0) {
      // pad remaining bits (should be flushed via rbspTrailing already)
      while (nbits != 0) putBit(0);
    }
    return buf;
  }
};

// Emit a NAL as Annex-B (00 00 00 01 + header byte + EBSP-escaped rbsp).
void emitNal(std::vector<uint8_t>& out, uint8_t nalHeader,
             const std::vector<uint8_t>& rbsp) {
  out.push_back(0);
  out.push_back(0);
  out.push_back(0);
  out.push_back(1);
  out.push_back(nalHeader);
  int zeros = 0;
  for (uint8_t b : rbsp) {
    if (zeros >= 2 && b <= 0x03) {
      out.push_back(0x03);
      zeros = 0;
    }
    out.push_back(b);
    if (b == 0)
      ++zeros;
    else
      zeros = 0;
  }
}

// Build an SPS rbsp for a baseline AVC stream.
std::vector<uint8_t> buildSps(uint32_t spsId, uint32_t numRefFrames,
                              uint32_t widthMbs, uint32_t heightMbs) {
  BitWriter bw;
  bw.putBits(66, 8);   // profile_idc baseline
  bw.putBits(0, 8);    // constraint flags + reserved
  bw.putBits(30, 8);   // level_idc
  bw.ue(spsId);        // seq_parameter_set_id
  bw.ue(0);            // log2_max_frame_num_minus4
  bw.ue(0);            // pic_order_cnt_type
  bw.ue(0);            // log2_max_pic_order_cnt_lsb_minus4
  bw.ue(numRefFrames); // max_num_ref_frames (fuzzer-owned)
  bw.putBit(0);        // gaps_in_frame_num_value_allowed_flag
  bw.ue(widthMbs - 1);  // pic_width_in_mbs_minus1
  bw.ue(heightMbs - 1); // pic_height_in_map_units_minus1
  bw.putBit(1);        // frame_mbs_only_flag
  bw.putBit(0);        // direct_8x8_inference_flag
  bw.putBit(0);        // frame_cropping_flag
  bw.putBit(0);        // vui_parameters_present_flag
  bw.rbspTrailing();
  return bw.take();
}

std::vector<uint8_t> buildPps(uint32_t ppsId, uint32_t spsId) {
  BitWriter bw;
  bw.ue(ppsId);  // pic_parameter_set_id
  bw.ue(spsId);  // seq_parameter_set_id
  bw.putBit(0);  // entropy_coding_mode_flag
  bw.putBit(0);  // bottom_field_pic_order_in_frame_present_flag
  bw.ue(0);      // num_slice_groups_minus1
  bw.ue(0);      // num_ref_idx_l0_default_active_minus1
  bw.ue(0);      // num_ref_idx_l1_default_active_minus1
  bw.putBit(0);  // weighted_pred_flag
  bw.putBits(0, 2); // weighted_bipred_idc
  bw.se(0);      // pic_init_qp_minus26
  bw.se(0);      // pic_init_qs_minus26
  bw.se(0);      // chroma_qp_index_offset
  bw.putBit(0);  // deblocking_filter_control_present_flag
  bw.putBit(0);  // constrained_intra_pred_flag
  bw.putBit(0);  // redundant_pic_cnt_present_flag
  bw.rbspTrailing();
  return bw.take();
}

// Build an IDR slice header rbsp (slice_type I).
std::vector<uint8_t> buildIdrSlice(uint32_t ppsId, uint32_t idrId) {
  BitWriter bw;
  bw.ue(0);      // first_mb_in_slice
  bw.ue(7);      // slice_type = I (7 == I, all slices)
  bw.ue(ppsId);  // pic_parameter_set_id
  bw.putBits(0, 4); // frame_num (log2_max_frame_num_minus4=0 -> 4 bits)
  bw.ue(idrId);  // idr_pic_id
  bw.putBits(0, 4); // pic_order_cnt_lsb (4 bits)
  // dec_ref_pic_marking (IDR): no_output_of_prior_pics_flag, long_term_reference_flag
  bw.putBit(0);  // no_output_of_prior_pics_flag
  bw.putBit(0);  // long_term_reference_flag  -> short-term IDR ref
  bw.se(0);      // slice_qp_delta
  bw.rbspTrailing();
  return bw.take();
}

// Build a P slice header rbsp with sliding-window ref marking.
// adaptive_ref_pic_marking_mode_flag = 0 drives SlidingWindow in WelsMarkAsRef.
std::vector<uint8_t> buildPSlice(uint32_t ppsId, uint32_t frameNum) {
  BitWriter bw;
  bw.ue(0);              // first_mb_in_slice
  bw.ue(5);              // slice_type = P (5 == P, all slices)
  bw.ue(ppsId);          // pic_parameter_set_id
  bw.putBits(frameNum & 0xF, 4); // frame_num (4 bits)
  bw.putBits(0, 4);      // pic_order_cnt_lsb
  bw.putBit(0);          // num_ref_idx_active_override_flag
  // ref_pic_list_modification (P): ref_pic_list_modification_flag_l0
  bw.putBit(0);
  // dec_ref_pic_marking (non-IDR, nal_ref_idc != 0):
  bw.putBit(0);          // adaptive_ref_pic_marking_mode_flag = 0 -> sliding window
  bw.se(0);              // slice_qp_delta
  bw.rbspTrailing();
  return bw.take();
}

ISVCDecoder* g_decoder = nullptr;

void ensureInit() {
  if (g_decoder) return;
  WelsCreateDecoder(&g_decoder);
  if (!g_decoder) return;
  SDecodingParam sDecParam;
  memset(&sDecParam, 0, sizeof(sDecParam));
  sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
  g_decoder->Initialize(&sDecParam);
  int level = (int)WELS_LOG_QUIET;
  g_decoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &level);
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 6) return 0;

  ensureInit();
  if (!g_decoder) return 0;

  // --- Carve controlling fields from the fuzz bytes (NOT clamped to safe) ---
  // num_ref_frames: fuzzer owns the sliding-window window size.
  uint32_t numRefFrames = (uint32_t)(data[0] & 0x0F);  // 0..15
  // initial resolution (in MBs).
  uint32_t w0 = (uint32_t)(data[1] & 0x07) + 1;  // 1..8
  uint32_t h0 = (uint32_t)(data[2] & 0x07) + 1;  // 1..8
  // changed resolution (in MBs) -- the delta that may strand a short-term ref.
  uint32_t w1 = (uint32_t)(data[3] & 0x07) + 1;  // 1..8
  uint32_t h1 = (uint32_t)(data[4] & 0x07) + 1;  // 1..8
  // how many short-term P refs to push before the resolution change.
  uint32_t nFill = (uint32_t)(data[5] & 0x0F);   // 0..15
  // EC mode selector (controls eEcActiveIdc branch in WelsMarkAsRef).
  int ecMode = (size > 6) ? (int)(data[6] % 4) : 0;

  // Toggle error-concealment IDC per input -- distinct option route.
  int ecIdc;
  switch (ecMode) {
    case 0: ecIdc = (int)ERROR_CON_DISABLE; break;
    case 1: ecIdc = (int)ERROR_CON_FRAME_COPY; break;
    case 2: ecIdc = (int)ERROR_CON_SLICE_COPY; break;
    default: ecIdc = (int)ERROR_CON_SLICE_MV_COPY_CROSS_IDR; break;
  }
  g_decoder->SetOption(DECODER_OPTION_ERROR_CON_IDC, &ecIdc);

  // --- Build the synthetic Annex-B stream ---
  std::vector<uint8_t> stream;

  const uint8_t SPS_HDR = 0x67;  // nal_ref_idc=3, type=7 SPS
  const uint8_t PPS_HDR = 0x68;  // nal_ref_idc=3, type=8 PPS
  const uint8_t IDR_HDR = 0x65;  // nal_ref_idc=3, type=5 IDR slice
  const uint8_t P_HDR   = 0x61;  // nal_ref_idc=3, type=1 non-IDR ref slice

  // SPS #0 + PPS #0 at initial resolution.
  emitNal(stream, SPS_HDR, buildSps(0, numRefFrames, w0, h0));
  emitNal(stream, PPS_HDR, buildPps(0, 0));

  // IDR -> establishes a short-term reference.
  emitNal(stream, IDR_HDR, buildIdrSlice(0, 0));

  // Fill the sliding window with short-term P refs.
  uint32_t fn = 1;
  for (uint32_t i = 0; i < nFill; ++i) {
    emitNal(stream, P_HDR, buildPSlice(0, fn));
    fn = (fn + 1) & 0xF;
  }

  // Resolution-changing SPS (same sps_id -> overwrite, triggers resync) + PPS.
  emitNal(stream, SPS_HDR, buildSps(0, numRefFrames, w1, h1));
  emitNal(stream, PPS_HDR, buildPps(0, 0));

  // Second IDR at the new resolution to re-anchor the DPB under resync.
  emitNal(stream, IDR_HDR, buildIdrSlice(0, 1));

  // One more ref P-slice to force sliding-window eviction of the oldest
  // short-term ref, which may be a buffer freed by the resolution resync.
  emitNal(stream, P_HDR, buildPSlice(0, (fn + 1) & 0xF));
  emitNal(stream, P_HDR, buildPSlice(0, (fn + 2) & 0xF));

  // Splice in raw fuzz payload as an extra (potentially malformed) slice body,
  // so the fuzzer can mutate toward slice-header fields it does not yet reach.
  if (size > 7) {
    std::vector<uint8_t> extra(data + 7, data + size);
    emitNal(stream, P_HDR, extra);
  }

  // --- Drive the real public API through the touched region ---
  uint8_t* pData[3] = {nullptr, nullptr, nullptr};
  SBufferInfo sDstBufInfo;
  memset(&sDstBufInfo, 0, sizeof(sDstBufInfo));

  g_decoder->DecodeFrameNoDelay(stream.data(), (int)stream.size(), pData,
                                &sDstBufInfo);

  // Flush any pending AU so the last ref-marking pass runs.
  memset(&sDstBufInfo, 0, sizeof(sDstBufInfo));
  pData[0] = pData[1] = pData[2] = nullptr;
  g_decoder->DecodeFrameNoDelay(nullptr, 0, pData, &sDstBufInfo);

  // Real post-decode query -- exercises GetOption on the FRAME_NUM path.
  int frameNumOut = 0;
  g_decoder->GetOption(DECODER_OPTION_FRAME_NUM, &frameNumOut);

  return 0;
}