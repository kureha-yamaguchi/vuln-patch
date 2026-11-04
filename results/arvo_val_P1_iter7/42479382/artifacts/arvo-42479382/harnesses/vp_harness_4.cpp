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

// ---- minimal Annex-B / RBSP bit writer -------------------------------------
namespace {

struct BitWriter {
  std::vector<uint8_t> bytes;
  uint32_t cur = 0;
  int nbits = 0;

  void putBit(uint32_t b) {
    cur = (cur << 1) | (b & 1u);
    if (++nbits == 8) {
      bytes.push_back((uint8_t)cur);
      cur = 0;
      nbits = 0;
    }
  }
  void putBits(uint32_t val, int n) {
    for (int i = n - 1; i >= 0; --i) putBit((val >> i) & 1u);
  }
  void ue(uint32_t v) {
    // Exp-Golomb unsigned
    uint32_t x = v + 1;
    int leading = 0;
    uint32_t t = x;
    while (t > 1) { t >>= 1; leading++; }
    for (int i = 0; i < leading; ++i) putBit(0);
    for (int i = leading; i >= 0; --i) putBit((x >> i) & 1u);
  }
  void se(int32_t v) {
    uint32_t mapped;
    if (v <= 0) mapped = (uint32_t)(-2 * v);
    else mapped = (uint32_t)(2 * v - 1);
    ue(mapped);
  }
  void align() {
    // rbsp trailing bits: stop bit then zeros
    putBit(1);
    while (nbits != 0) putBit(0);
  }
  std::vector<uint8_t> finish() {
    if (nbits != 0) {
      // pad remaining bits
      while (nbits != 0) putBit(0);
    }
    return bytes;
  }
};

// Emit NAL with start code + emulation prevention
void emitNal(std::vector<uint8_t>& out, uint8_t nalHdr, const std::vector<uint8_t>& rbsp) {
  out.push_back(0); out.push_back(0); out.push_back(0); out.push_back(1);
  out.push_back(nalHdr);
  int zeroRun = 0;
  for (size_t i = 0; i < rbsp.size(); ++i) {
    uint8_t b = rbsp[i];
    if (zeroRun >= 2 && b <= 3) {
      out.push_back(3);
      zeroRun = 0;
    }
    out.push_back(b);
    if (b == 0) zeroRun++;
    else zeroRun = 0;
  }
}

// Build an SPS RBSP for baseline profile with given mb width/height.
std::vector<uint8_t> buildSps(uint32_t spsId, uint32_t mbW, uint32_t mbH,
                              uint32_t log2MaxFrameNum, uint32_t numRefFrames) {
  BitWriter bw;
  bw.putBits(66, 8);          // profile_idc = baseline
  bw.putBits(0, 8);           // constraint flags + reserved
  bw.putBits(30, 8);          // level_idc
  bw.ue(spsId);               // seq_parameter_set_id
  bw.ue(log2MaxFrameNum - 4); // log2_max_frame_num_minus4
  bw.ue(0);                   // pic_order_cnt_type = 0
  bw.ue(4);                   // log2_max_pic_order_cnt_lsb_minus4
  bw.ue(numRefFrames);        // max_num_ref_frames
  bw.putBit(0);               // gaps_in_frame_num_value_allowed_flag
  bw.ue(mbW - 1);             // pic_width_in_mbs_minus1
  bw.ue(mbH - 1);             // pic_height_in_map_units_minus1
  bw.putBit(1);               // frame_mbs_only_flag
  bw.putBit(0);               // direct_8x8_inference_flag
  bw.putBit(0);               // frame_cropping_flag
  bw.putBit(0);               // vui_parameters_present_flag
  bw.align();
  return bw.finish();
}

std::vector<uint8_t> buildPps(uint32_t ppsId, uint32_t spsId) {
  BitWriter bw;
  bw.ue(ppsId);     // pic_parameter_set_id
  bw.ue(spsId);     // seq_parameter_set_id
  bw.putBit(0);     // entropy_coding_mode_flag
  bw.putBit(0);     // bottom_field_pic_order_in_frame_present_flag
  bw.ue(0);         // num_slice_groups_minus1
  bw.ue(0);         // num_ref_idx_l0_default_active_minus1
  bw.ue(0);         // num_ref_idx_l1_default_active_minus1
  bw.putBit(0);     // weighted_pred_flag
  bw.putBits(0, 2); // weighted_bipred_idc
  bw.se(0);         // pic_init_qp_minus26
  bw.se(0);         // pic_init_qs_minus26
  bw.se(0);         // chroma_qp_index_offset
  bw.putBit(0);     // deblocking_filter_control_present_flag
  bw.putBit(0);     // constrained_intra_pred_flag
  bw.putBit(0);     // redundant_pic_cnt_present_flag
  bw.align();
  return bw.finish();
}

// Build a slice header RBSP (header only; a few macroblock-ish bits follow).
// sliceType: 2=I,7=I(all), 0=P,5=P(all)
std::vector<uint8_t> buildSliceHeader(uint32_t firstMb, uint32_t sliceType,
                                      uint32_t ppsId, uint32_t frameNum,
                                      uint32_t log2MaxFrameNum, bool isIdr,
                                      uint32_t idrPicId, uint32_t pocLsb,
                                      bool adaptiveMmco, bool haveMmco,
                                      uint32_t mmcoType, int32_t diffPicNum,
                                      uint32_t longTermPicNum,
                                      int32_t longTermFrameIdx) {
  BitWriter bw;
  bw.ue(firstMb);          // first_mb_in_slice
  bw.ue(sliceType);        // slice_type
  bw.ue(ppsId);            // pic_parameter_set_id
  bw.putBits(frameNum, log2MaxFrameNum); // frame_num
  if (isIdr) {
    bw.ue(idrPicId);       // idr_pic_id
  }
  // pic_order_cnt_type == 0
  bw.putBits(pocLsb, 8);   // pic_order_cnt_lsb (log2_max_poc_lsb = 8)

  bool isP = (sliceType == 0 || sliceType == 5);

  if (isP) {
    bw.putBit(0);          // num_ref_idx_active_override_flag
    bw.putBit(0);          // ref_pic_list_modification_flag_l0
  }

  // dec_ref_pic_marking
  if (isIdr) {
    bw.putBit(0);          // no_output_of_prior_pics_flag
    bw.putBit(0);          // long_term_reference_flag
  } else {
    bw.putBit(adaptiveMmco ? 1 : 0); // adaptive_ref_pic_marking_mode_flag
    if (adaptiveMmco) {
      if (haveMmco) {
        bw.ue(mmcoType);   // memory_management_control_operation
        // MMCO_SHORT2UNUSED(1): difference_of_pic_nums_minus1
        // MMCO_LONG2UNUSED(2): long_term_pic_num
        // MMCO_SHORT2LONG(3): difference_of_pic_nums_minus1, long_term_frame_idx
        // MMCO_SET_MAX_LONG(4): max_long_term_frame_idx_plus1
        // MMCO_RESET(5): (none)
        // MMCO_LONG(6): long_term_frame_idx
        if (mmcoType == 1) {
          bw.ue((uint32_t)(diffPicNum > 0 ? diffPicNum - 1 : 0));
        } else if (mmcoType == 2) {
          bw.ue(longTermPicNum);
        } else if (mmcoType == 3) {
          bw.ue((uint32_t)(diffPicNum > 0 ? diffPicNum - 1 : 0));
          bw.ue((uint32_t)(longTermFrameIdx < 0 ? 0 : longTermFrameIdx));
        } else if (mmcoType == 4) {
          bw.ue((uint32_t)(longTermFrameIdx + 1));
        } else if (mmcoType == 6) {
          bw.ue((uint32_t)(longTermFrameIdx < 0 ? 0 : longTermFrameIdx));
        }
      }
      bw.ue(0);            // MMCO_END
    }
  }

  bw.se(0);                // slice_qp_delta
  // a few macroblock payload bits to make the slice non-empty
  bw.ue(0);                // (mb_type-ish / skip run placeholder)
  bw.align();
  return bw.finish();
}

} // namespace

// ---------------------------------------------------------------------------

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 8) return 0;

  // Carve controlling fields from the fuzz input. Give the fuzzer full range
  // on long_term_frame_idx, the short frame_num diff and res-B dimensions.
  uint32_t longTermIdx   = data[0];                 // colliding LT idx (0..255)
  uint32_t shortFrameNum = data[1];                 // short frame num driver
  int32_t  diffPicNum    = (int32_t)(data[2] & 0x0f); // diff_of_pic_nums
  uint32_t mbW_B         = (uint32_t)(data[3] & 0x3f) + 1; // res B width
  uint32_t mbH_B         = (uint32_t)(data[4] & 0x3f) + 1; // res B height
  uint32_t numRefFrames  = (uint32_t)(data[5] & 0x07) + 1;
  uint32_t mmcoType      = (uint32_t)(data[6] % 7);  // 0..6 ; 3 = SHORT2LONG
  uint32_t extraBits     = data[7];

  (void)extraBits;

  const uint32_t log2MaxFrameNum = 8; // -> log2_max_frame_num_minus4 = 4
  const uint32_t frameNumMask = (1u << log2MaxFrameNum) - 1;

  // Resolution A (small, fixed) and resolution B (fuzzer-controlled) differ,
  // forcing SyncPictureResolutionExt -> DPB realloc between the two SPS.
  const uint32_t mbW_A = 4, mbH_A = 4;

  std::vector<uint8_t> stream;

  // --- Sequence A: SPS(A) + PPS + IDR ---
  {
    std::vector<uint8_t> sps = buildSps(0, mbW_A, mbH_A, log2MaxFrameNum, numRefFrames);
    emitNal(stream, 0x67 /* nal_ref_idc=3, type=7 SPS */, sps);

    std::vector<uint8_t> pps = buildPps(0, 0);
    emitNal(stream, 0x68 /* nal_ref_idc=3, type=8 PPS */, pps);

    std::vector<uint8_t> idr = buildSliceHeader(
        0, 7 /*I all*/, 0, 0, log2MaxFrameNum, true /*idr*/, 0, 0,
        false, false, 0, 0, 0, 0);
    emitNal(stream, 0x65 /* nal_ref_idc=3, type=5 IDR slice */, idr);
  }

  // --- A P-frame that marks its picture long-term via MMCO_SHORT2LONG,
  //     establishing a long-term ref with index longTermIdx. This primes the
  //     long-term list so a later SHORT2LONG with the same idx collides. ---
  {
    std::vector<uint8_t> p = buildSliceHeader(
        0, 0 /*P*/, 0, (shortFrameNum) & frameNumMask, log2MaxFrameNum,
        false, 0, 1 /*poc*/,
        true /*adaptive*/, true /*haveMmco*/, 3 /*SHORT2LONG*/,
        0 /*diffPicNum=0 -> current-ish short*/, 0,
        (int32_t)longTermIdx);
    emitNal(stream, 0x61 /* nal_ref_idc=3, type=1 non-IDR slice */, p);
  }

  // --- Resolution change: SPS(B) with fuzzer-controlled dimensions,
  //     triggering SyncPictureResolutionExt -> WelsRequestMem ->
  //     DestroyPicBuff -> FreePicture, freeing SPicture buffers while the
  //     long-term list still references them. ---
  {
    std::vector<uint8_t> spsB = buildSps(0, mbW_B, mbH_B, log2MaxFrameNum, numRefFrames);
    emitNal(stream, 0x67, spsB);
    std::vector<uint8_t> ppsB = buildPps(0, 0);
    emitNal(stream, 0x68, ppsB);
  }

  // --- P-slice with MMCO (fuzzer chooses type; 3 = SHORT2LONG) reusing the
  //     same longTermIdx. MarkAsLongTerm -> WelsDelLongFromListSetUnref on the
  //     stale (freed after realloc) long-term entry -> SetUnRef UAF. ---
  {
    std::vector<uint8_t> p = buildSliceHeader(
        0, 0 /*P*/, 0, (shortFrameNum + 1) & frameNumMask, log2MaxFrameNum,
        false, 0, 2 /*poc*/,
        true /*adaptive*/, true /*haveMmco*/, mmcoType,
        diffPicNum, longTermIdx /*long_term_pic_num*/,
        (int32_t)longTermIdx /*long_term_frame_idx collides*/);
    emitNal(stream, 0x61, p);
  }

  // Append terminal start code (mirrors reference harness slicing behaviour).
  stream.push_back(0); stream.push_back(0); stream.push_back(0); stream.push_back(1);

  // --- Decoder setup (once per input; matches reference harness init). ---
  ISVCDecoder *pDecoder = nullptr;
  SDecodingParam sDecParam;
  memset(&sDecParam, 0, sizeof(sDecParam));
  sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;      // EC active (default-ish)
  sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;

  if (WelsCreateDecoder(&pDecoder) != 0 || pDecoder == nullptr) return 0;
  if (pDecoder->Initialize(&sDecParam) != 0) {
    WelsDestroyDecoder(pDecoder);
    return 0;
  }
  int iLevelSetting = (int)WELS_LOG_QUIET;
  pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

  // --- NEW ROUTE: drive through the legacy stride-based DecodeFrame() public
  //     API (not exercised by prior harnesses) which reaches DecodeFrame2 ->
  //     WelsDecodeBs -> CheckAndFinishLastPic -> ... -> MMCOProcess ->
  //     MarkAsLongTerm -> WelsDelLongFromListSetUnref -> SetUnRef. ---
  {
    unsigned char *pData[3] = {nullptr, nullptr, nullptr};
    int iStride[2] = {0, 0};
    int iWidth = 0, iHeight = 0;

    // Feed the whole stream in one shot via the legacy DecodeFrame API.
    pDecoder->DecodeFrame(stream.data(), (int)stream.size(),
                          pData, iStride, iWidth, iHeight);

    // Flush trailing AU (NULL/0) to run end-of-stream marking paths.
    pDecoder->DecodeFrame(nullptr, 0, pData, iStride, iWidth, iHeight);
  }

  int iEnd = 1;
  pDecoder->SetOption(DECODER_OPTION_END_OF_STREAM, (void *)&iEnd);

  pDecoder->Uninitialize();
  WelsDestroyDecoder(pDecoder);
  return 0;
}