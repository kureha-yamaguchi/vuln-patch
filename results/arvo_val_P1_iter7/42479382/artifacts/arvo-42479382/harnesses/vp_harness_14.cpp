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

// Minimal bit writer for Annex-B RBSP construction.
namespace {

struct BitW {
  std::vector<uint8_t> bytes;
  uint32_t cur = 0;
  int nbits = 0;
  void bit(uint32_t b) {
    cur = (cur << 1) | (b & 1u);
    if (++nbits == 8) { bytes.push_back((uint8_t)cur); cur = 0; nbits = 0; }
  }
  void bits(uint32_t v, int n) { for (int i = n - 1; i >= 0; --i) bit((v >> i) & 1u); }
  void ue(uint32_t v) {
    uint32_t x = v + 1;
    int len = 0; while ((1u << len) <= x) ++len; // leading zeros
    for (int i = 0; i < len - 1; ++i) bit(0);
    for (int i = len - 1; i >= 0; --i) bit((x >> i) & 1u);
  }
  void se(int32_t v) {
    uint32_t u = v <= 0 ? (uint32_t)(-2 * v) : (uint32_t)(2 * v - 1);
    ue(u);
  }
  void align() { while (nbits) bit(0); }
};

// Emulation Prevention (RBSP -> EBSP) + start-code emit into out.
void emitNal(std::vector<uint8_t>& out, const std::vector<uint8_t>& rbsp, uint8_t nalHeader) {
  out.push_back(0); out.push_back(0); out.push_back(0); out.push_back(1);
  out.push_back(nalHeader);
  int zeros = 0;
  for (size_t i = 0; i < rbsp.size(); ++i) {
    uint8_t b = rbsp[i];
    if (zeros >= 2 && b <= 0x03) {
      out.push_back(0x03);
      zeros = 0;
    }
    out.push_back(b);
    if (b == 0) ++zeros; else zeros = 0;
  }
}

// Build an SPS RBSP (baseline, profile_idc=66) with given mb dims and num_ref_frames.
void buildSps(std::vector<uint8_t>& out, uint32_t mbW, uint32_t mbH, uint32_t numRef,
              uint32_t spsId, uint32_t log2MaxFrameNum) {
  BitW b;
  b.bits(66, 8);        // profile_idc
  b.bits(0, 8);         // constraint flags + reserved
  b.bits(30, 8);        // level_idc
  b.ue(spsId);          // seq_parameter_set_id
  b.ue(log2MaxFrameNum - 4); // log2_max_frame_num_minus4
  b.ue(0);              // pic_order_cnt_type = 0
  b.ue(4);              // log2_max_pic_order_cnt_lsb_minus4
  b.ue(numRef);         // max_num_ref_frames
  b.bit(0);             // gaps_in_frame_num_value_allowed_flag
  b.ue(mbW - 1);        // pic_width_in_mbs_minus1
  b.ue(mbH - 1);        // pic_height_in_map_units_minus1
  b.bit(1);             // frame_mbs_only_flag
  b.bit(0);             // direct_8x8_inference_flag
  b.bit(0);             // frame_cropping_flag
  b.bit(0);             // vui_parameters_present_flag
  b.bit(1);             // rbsp_stop_one_bit
  b.align();
  out = b.bytes;
}

void buildPps(std::vector<uint8_t>& out, uint32_t ppsId, uint32_t spsId) {
  BitW b;
  b.ue(ppsId);
  b.ue(spsId);
  b.bit(0);  // entropy_coding_mode_flag (CAVLC)
  b.bit(0);  // bottom_field_pic_order_in_frame_present_flag
  b.ue(0);   // num_slice_groups_minus1
  b.ue(0);   // num_ref_idx_l0_default_active_minus1
  b.ue(0);   // num_ref_idx_l1_default_active_minus1
  b.bit(0);  // weighted_pred_flag
  b.bits(0, 2); // weighted_bipred_idc
  b.se(0);   // pic_init_qp_minus26
  b.se(0);   // pic_init_qs_minus26
  b.se(0);   // chroma_qp_index_offset
  b.bit(0);  // deblocking_filter_control_present_flag
  b.bit(0);  // constrained_intra_pred_flag
  b.bit(0);  // redundant_pic_cnt_present_flag
  b.bit(1);  // rbsp_stop_one_bit
  b.align();
  out = b.bytes;
}

// IDR slice header (slice_type I, non-adaptive IDR ref marking).
void buildIdrSlice(std::vector<uint8_t>& out, uint32_t ppsId, uint32_t log2MaxFrameNum,
                   uint32_t idrPicId) {
  BitW b;
  b.ue(0);                 // first_mb_in_slice
  b.ue(7);                 // slice_type = I (7 == I, all-same)
  b.ue(ppsId);             // pic_parameter_set_id
  b.bits(0, log2MaxFrameNum); // frame_num = 0
  b.ue(idrPicId);          // idr_pic_id
  b.bits(0, 8);            // pic_order_cnt_lsb (log2_max_poc_lsb = 8 bits)
  // dec_ref_pic_marking for IDR:
  b.bit(0);                // no_output_of_prior_pics_flag
  b.bit(0);                // long_term_reference_flag  => NON-adaptive IDR
  b.se(0);                 // slice_qp_delta
  b.bit(1);                // stop bit
  b.align();
  out = b.bytes;
}

// P slice header with NON-adaptive (sliding window) ref pic marking.
void buildPSlice(std::vector<uint8_t>& out, uint32_t ppsId, uint32_t log2MaxFrameNum,
                 uint32_t frameNum, uint32_t pocLsb) {
  BitW b;
  b.ue(0);                 // first_mb_in_slice
  b.ue(5);                 // slice_type = P (5 == P, all-same)
  b.ue(ppsId);             // pic_parameter_set_id
  b.bits(frameNum & ((1u << log2MaxFrameNum) - 1), log2MaxFrameNum); // frame_num
  b.bits(pocLsb & 0xFF, 8); // pic_order_cnt_lsb
  // num_ref_idx_active_override_flag
  b.bit(0);
  // ref_pic_list_modification: ref_pic_list_modification_flag_l0
  b.bit(0);
  // dec_ref_pic_marking (non-IDR):
  b.bit(0);                // adaptive_ref_pic_marking_mode_flag = 0 => SLIDING WINDOW
  b.se(0);                 // slice_qp_delta
  b.bit(1);                // stop bit
  b.align();
  out = b.bytes;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 8) return 0;

  // Carve controlling fields from fuzz bytes — give the fuzzer the full range.
  uint32_t numRef    = (uint32_t)(data[0] & 0x0F);          // max_num_ref_frames
  uint32_t nPFrames  = (uint32_t)(data[1] & 0x1F);          // P-frames per resolution
  uint32_t mbW_A     = (uint32_t)(data[2]);                 // res A width in mbs
  uint32_t mbH_A     = (uint32_t)(data[3]);                 // res A height in mbs
  uint32_t mbW_B     = (uint32_t)(data[4]);                 // res B width in mbs
  uint32_t mbH_B     = (uint32_t)(data[5]);                 // res B height in mbs
  uint32_t ecSel     = (uint32_t)(data[6]);                 // EC mode selector
  uint32_t log2fn    = 4u + (uint32_t)(data[7] & 0x03);     // log2_max_frame_num_minus4 in [4..7]

  // Keep dims within something the decoder can allocate, but let fuzzer move them.
  // Clamp only to legal non-zero bounds (not to "safe" values) so realloc still fires.
  if (mbW_A == 0) mbW_A = 1;
  if (mbH_A == 0) mbH_A = 1;
  if (mbW_B == 0) mbW_B = 1;
  if (mbH_B == 0) mbH_B = 1;
  if (mbW_A > 120) mbW_A = 120;
  if (mbH_A > 68)  mbH_A = 68;
  if (mbW_B > 120) mbW_B = 120;
  if (mbH_B > 68)  mbH_B = 68;
  if (nPFrames == 0) nPFrames = 1;
  if (nPFrames > 12) nPFrames = 12;

  // Build the full Annex-B stream.
  std::vector<uint8_t> stream;
  std::vector<uint8_t> rbsp;

  const uint32_t spsId = 0, ppsId = 0;
  const uint8_t NAL_SPS = 0x67; // ref_idc=3, type=7
  const uint8_t NAL_PPS = 0x68; // ref_idc=3, type=8
  const uint8_t NAL_IDR = 0x65; // ref_idc=3, type=5
  const uint8_t NAL_P   = 0x61; // ref_idc=3, type=1

  // --- Resolution A: SPS + PPS + IDR + P-frames (sliding window) ---
  buildSps(rbsp, mbW_A, mbH_A, numRef, spsId, log2fn); emitNal(stream, rbsp, NAL_SPS);
  buildPps(rbsp, ppsId, spsId);                         emitNal(stream, rbsp, NAL_PPS);
  buildIdrSlice(rbsp, ppsId, log2fn, 0);                emitNal(stream, rbsp, NAL_IDR);

  uint32_t fn = 1, poc = 2;
  for (uint32_t i = 0; i < nPFrames; ++i) {
    buildPSlice(rbsp, ppsId, log2fn, fn, poc);
    emitNal(stream, rbsp, NAL_P);
    ++fn; poc += 2;
  }

  // --- Resolution B: new SPS with DIFFERENT dims -> forces SyncPictureResolutionExt
  //     -> WelsRequestMem -> DestroyPicBuff -> FreePicture while refs still held.
  //     Then a non-IDR P frame with sliding-window marking so SlidingWindow()
  //     runs over stale reference list entries.
  buildSps(rbsp, mbW_B, mbH_B, numRef, spsId, log2fn); emitNal(stream, rbsp, NAL_SPS);
  buildPps(rbsp, ppsId, spsId);                         emitNal(stream, rbsp, NAL_PPS);

  for (uint32_t i = 0; i < nPFrames + 2; ++i) {
    buildPSlice(rbsp, ppsId, log2fn, fn, poc);
    emitNal(stream, rbsp, NAL_P);
    ++fn; poc += 2;
  }

  // Append any leftover fuzz payload as extra bytes in a final P-slice-ish NAL so
  // the fuzzer can perturb trailing bitstream state too.
  if (size > 8) {
    rbsp.assign(data + 8, data + size);
    emitNal(stream, rbsp, NAL_P);
  }

  // --- Decode via the public API (new route). ---
  ISVCDecoder *pDecoder = nullptr;
  if (WelsCreateDecoder(&pDecoder) != 0 || pDecoder == nullptr) return 0;

  SDecodingParam sDecParam;
  memset(&sDecParam, 0, sizeof(sDecParam));
  // EC active is what pushes SlidingWindow's error path into RemainOneBufferInDpbForEC.
  sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;

  if (pDecoder->Initialize(&sDecParam) != 0) {
    WelsDestroyDecoder(pDecoder);
    return 0;
  }

  int iLevelSetting = (int)WELS_LOG_QUIET;
  pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

  // Drive the EC mode from the fuzzer to vary the SlidingWindow fallback path.
  // This option call is a real route element exercised before the anchored decode.
  int ecMode;
  switch (ecSel % 4) {
    case 0: ecMode = ERROR_CON_DISABLE; break;
    case 1: ecMode = ERROR_CON_FRAME_COPY; break;
    case 2: ecMode = ERROR_CON_SLICE_COPY; break;
    default: ecMode = ERROR_CON_SLICE_COPY_CROSS_IDR_FREEZE_RES_CHANGE; break;
  }
  pDecoder->SetOption(DECODER_OPTION_ERROR_CON_IDC, &ecMode);

  // Feed the stream NAL-by-NAL (split on start codes), using DecodeFrameNoDelay.
  uint8_t* pData[3] = {nullptr, nullptr, nullptr};
  SBufferInfo sDstBufInfo;

  const uint8_t* buf = stream.data();
  size_t total = stream.size();
  size_t pos = 0;

  // find first start code
  auto isStart = [&](size_t i) -> int {
    if (i + 3 < total && buf[i] == 0 && buf[i+1] == 0 && buf[i+2] == 0 && buf[i+3] == 1) return 4;
    if (i + 2 < total && buf[i] == 0 && buf[i+1] == 0 && buf[i+2] == 1) return 3;
    return 0;
  };

  while (pos < total) {
    int sc = isStart(pos);
    if (!sc) { ++pos; continue; }
    size_t nalStart = pos;
    size_t scan = pos + sc;
    size_t nalEnd = total;
    while (scan < total) {
      int s2 = isStart(scan);
      if (s2) { nalEnd = scan; break; }
      ++scan;
    }
    memset(&sDstBufInfo, 0, sizeof(sDstBufInfo));
    pData[0] = pData[1] = pData[2] = nullptr;
    pDecoder->DecodeFrameNoDelay(buf + nalStart, (int)(nalEnd - nalStart), pData, &sDstBufInfo);
    pos = nalEnd;
  }

  // flush
  memset(&sDstBufInfo, 0, sizeof(sDstBufInfo));
  pData[0] = pData[1] = pData[2] = nullptr;
  pDecoder->DecodeFrameNoDelay(nullptr, 0, pData, &sDstBufInfo);

  pDecoder->Uninitialize();
  WelsDestroyDecoder(pDecoder);
  return 0;
}