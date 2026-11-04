#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>

#include "codec_def.h"
#include "codec_app_def.h"
#include "codec_api.h"
#include "typedefs.h"

// H6 route: drive WelsMarkAsRef on a NORMALLY-decoded (non-EC) reference frame
// after a resolution change, using MMCO_SET_MAX_LONG (type 4) scanning the long
// ref list. The distinguishing NEW ROUTE for this harness is that error
// concealment is DISABLED (ERROR_CON_DISABLE), so CheckAndFinishLastPic never
// enters MarkECFrameAsRef and WelsMarkAsRef is instead reached via the normal
// DecodeCurrentAccessUnit decode path. That is a different option set and a
// different call sequence into the region than the EC-driven harnesses, and it
// exercises the MMCO_SET_MAX_LONG scan over pLongRefList (pRefPic->pLongRefList
// [LIST_0][i]->iLongTermFrameIdx) which no accepted harness drives.
//
// The container is built in-harness: fixed Annex-B start codes and SPS/PPS/IDR
// shells, with the fuzzer owning SPS width/height (to trigger a resolution
// change and DPB reallocation) and the slice bytes that drive the ref-picture
// marking fields. We splice fuzz bytes into the fields that matter and keep the
// fixed header bytes that make the library take the AVC/non-EC branch.

namespace {

// ---- small Annex-B bitstream writer -----------------------------------------
struct BitWriter {
  std::unique_ptr<uint8_t[]> buf;
  size_t cap;
  size_t bytePos;
  int bitPos; // 0..7, next bit to write (MSB first)

  BitWriter(size_t capacity) : buf(new uint8_t[capacity]), cap(capacity), bytePos(0), bitPos(0) {
    memset(buf.get(), 0, capacity);
  }
  void putBit(uint32_t b) {
    if (bytePos >= cap) return;
    if (b & 1) buf[bytePos] |= (uint8_t)(1 << (7 - bitPos));
    bitPos++;
    if (bitPos == 8) { bitPos = 0; bytePos++; }
  }
  void putBits(uint32_t val, int n) {
    for (int i = n - 1; i >= 0; i--) putBit((val >> i) & 1);
  }
  void putUE(uint32_t v) {
    uint32_t x = v + 1;
    int nbits = 0;
    uint32_t t = x;
    while (t) { nbits++; t >>= 1; }
    for (int i = 0; i < nbits - 1; i++) putBit(0);
    for (int i = nbits - 1; i >= 0; i--) putBit((x >> i) & 1);
  }
  void putSE(int32_t v) {
    uint32_t code = (v <= 0) ? (uint32_t)(-2 * v) : (uint32_t)(2 * v - 1);
    putUE(code);
  }
  void align() { while (bitPos != 0) putBit(0); }
  size_t sizeBytes() const { return bytePos + (bitPos ? 1 : 0); }
};

// append Annex-B NAL (with 00 00 00 01 start code and nal header byte) into out
void appendNal(std::unique_ptr<uint8_t[]>& out, size_t& outLen, size_t outCap,
               uint8_t nalHeader, const uint8_t* rbsp, size_t rbspLen) {
  const uint8_t sc[4] = {0, 0, 0, 1};
  if (outLen + 4 + 1 + rbspLen * 2 + 8 > outCap) return;
  memcpy(out.get() + outLen, sc, 4); outLen += 4;
  out.get()[outLen++] = nalHeader;
  // emulation-prevention insertion for rbsp
  int zeroRun = 0;
  for (size_t i = 0; i < rbspLen; i++) {
    uint8_t b = rbsp[i];
    if (zeroRun >= 2 && b <= 0x03) {
      out.get()[outLen++] = 0x03;
      zeroRun = 0;
    }
    out.get()[outLen++] = b;
    if (b == 0) zeroRun++; else zeroRun = 0;
  }
}

// Build an SPS rbsp for baseline profile, given mb width/height.
size_t buildSps(uint8_t* dst, size_t dstCap, uint32_t picWidthMbsM1, uint32_t picHeightMapM1,
                uint32_t spsId, uint32_t log2MaxFrameNumM4, uint32_t numRefFrames) {
  BitWriter bw(dstCap);
  bw.putBits(66, 8);   // profile_idc = baseline
  bw.putBits(0, 8);    // constraint flags + reserved
  bw.putBits(30, 8);   // level_idc
  bw.putUE(spsId);     // seq_parameter_set_id
  bw.putUE(log2MaxFrameNumM4);  // log2_max_frame_num_minus4
  bw.putUE(0);         // pic_order_cnt_type = 0
  bw.putUE(4);         // log2_max_pic_order_cnt_lsb_minus4
  bw.putUE(numRefFrames); // max_num_ref_frames
  bw.putBit(0);        // gaps_in_frame_num_value_allowed_flag
  bw.putUE(picWidthMbsM1);   // pic_width_in_mbs_minus1
  bw.putUE(picHeightMapM1);  // pic_height_in_map_units_minus1
  bw.putBit(1);        // frame_mbs_only_flag
  bw.putBit(0);        // direct_8x8_inference_flag
  bw.putBit(0);        // frame_cropping_flag
  bw.putBit(0);        // vui_parameters_present_flag
  bw.putBit(1);        // rbsp stop bit
  bw.align();
  size_t n = bw.sizeBytes();
  if (n > dstCap) n = dstCap;
  memcpy(dst, bw.buf.get(), n);
  return n;
}

// Build a PPS rbsp.
size_t buildPps(uint8_t* dst, size_t dstCap, uint32_t ppsId, uint32_t spsId) {
  BitWriter bw(dstCap);
  bw.putUE(ppsId);     // pic_parameter_set_id
  bw.putUE(spsId);     // seq_parameter_set_id
  bw.putBit(0);        // entropy_coding_mode_flag
  bw.putBit(0);        // bottom_field_pic_order_in_frame_present_flag
  bw.putUE(0);         // num_slice_groups_minus1
  bw.putUE(0);         // num_ref_idx_l0_default_active_minus1
  bw.putUE(0);         // num_ref_idx_l1_default_active_minus1
  bw.putBit(0);        // weighted_pred_flag
  bw.putBits(0, 2);    // weighted_bipred_idc
  bw.putSE(0);         // pic_init_qp_minus26
  bw.putSE(0);         // pic_init_qs_minus26
  bw.putSE(0);         // chroma_qp_index_offset
  bw.putBit(1);        // deblocking_filter_control_present_flag
  bw.putBit(0);        // constrained_intra_pred_flag
  bw.putBit(0);        // redundant_pic_cnt_present_flag
  bw.putBit(1);        // rbsp stop bit
  bw.align();
  size_t n = bw.sizeBytes();
  if (n > dstCap) n = dstCap;
  memcpy(dst, bw.buf.get(), n);
  return n;
}

// Build an IDR slice rbsp. bLongTermRef drives long_term_reference_flag.
size_t buildIdrSlice(uint8_t* dst, size_t dstCap, uint32_t frameNum, uint32_t ppsId,
                     uint32_t log2MaxFrameNumM4, bool bLongTermRef, uint32_t idrPicId,
                     uint32_t pocLsb) {
  BitWriter bw(dstCap);
  bw.putUE(0);             // first_mb_in_slice
  bw.putUE(7);             // slice_type = 7 (I, all slices I)
  bw.putUE(ppsId);         // pic_parameter_set_id
  int fnBits = (int)(log2MaxFrameNumM4 + 4);
  bw.putBits(frameNum, fnBits); // frame_num
  bw.putUE(idrPicId);      // idr_pic_id
  bw.putBits(pocLsb, 8);   // pic_order_cnt_lsb (log2_max=4 -> 4+4=8 bits)
  // dec_ref_pic_marking for IDR:
  bw.putBit(0);            // no_output_of_prior_pics_flag
  bw.putBit(bLongTermRef ? 1 : 0); // long_term_reference_flag
  bw.putSE(0);             // slice_qp_delta
  bw.putUE(0);             // disable_deblocking_filter_idc
  bw.putSE(0);             // slice_alpha_c0_offset_div2
  bw.putSE(0);             // slice_beta_offset_div2
  bw.putBit(1);            // rbsp stop bit
  bw.align();
  size_t n = bw.sizeBytes();
  if (n > dstCap) n = dstCap;
  memcpy(dst, bw.buf.get(), n);
  return n;
}

// Build a P slice rbsp with adaptive ref pic marking carrying MMCO opcodes.
// mmcoType / arg fields come from fuzzer.
size_t buildPSlice(uint8_t* dst, size_t dstCap, uint32_t frameNum, uint32_t ppsId,
                   uint32_t log2MaxFrameNumM4, uint32_t pocLsb,
                   uint32_t mmcoType, uint32_t arg1, uint32_t arg2,
                   bool adaptiveMarking) {
  BitWriter bw(dstCap);
  bw.putUE(0);             // first_mb_in_slice
  bw.putUE(5);             // slice_type = 5 (P, all slices)
  bw.putUE(ppsId);         // pic_parameter_set_id
  int fnBits = (int)(log2MaxFrameNumM4 + 4);
  bw.putBits(frameNum, fnBits); // frame_num
  bw.putBits(pocLsb, 8);   // pic_order_cnt_lsb
  // num_ref_idx_active_override_flag
  bw.putBit(0);
  // ref_pic_list_modification (P): ref_pic_list_modification_flag_l0
  bw.putBit(0);
  // dec_ref_pic_marking (nal_ref_idc != 0, non-IDR):
  bw.putBit(adaptiveMarking ? 1 : 0); // adaptive_ref_pic_marking_mode_flag
  if (adaptiveMarking) {
    // One MMCO op from fuzzer, then MMCO_END (0).
    bw.putUE(mmcoType);
    switch (mmcoType) {
      case 1: // MMCO_SHORT2UNUSED: difference_of_pic_nums_minus1
        bw.putUE(arg1);
        break;
      case 2: // MMCO_LONG2UNUSED: long_term_pic_num
        bw.putUE(arg1);
        break;
      case 3: // MMCO_SHORT2LONG: diff_of_pic_nums_minus1, long_term_frame_idx
        bw.putUE(arg1);
        bw.putUE(arg2);
        break;
      case 4: // MMCO_SET_MAX_LONG: max_long_term_frame_idx_plus1
        bw.putUE(arg1);
        break;
      case 5: // MMCO_RESET: no args
        break;
      case 6: // MMCO_LONG: long_term_frame_idx
        bw.putUE(arg1);
        break;
      default:
        break;
    }
    bw.putUE(0); // MMCO_END
  }
  bw.putSE(0);             // slice_qp_delta
  bw.putUE(0);             // disable_deblocking_filter_idc
  bw.putSE(0);             // slice_alpha_c0_offset_div2
  bw.putSE(0);             // slice_beta_offset_div2
  bw.putBit(1);            // rbsp stop bit
  bw.align();
  size_t n = bw.sizeBytes();
  if (n > dstCap) n = dstCap;
  memcpy(dst, bw.buf.get(), n);
  return n;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 16) return 0;

  // Carve controlling fields from fuzz bytes. Give the fuzzer the whole range:
  // these drive the resolution change and the MMCO opcode/args that reach the
  // MMCO_SET_MAX_LONG scan in WelsMarkAsRef.
  size_t p = 0;
  uint32_t wA_mb   = (uint32_t)(data[p++] % 16) + 1;   // res A width in MBs
  uint32_t hA_mb   = (uint32_t)(data[p++] % 16) + 1;   // res A height in MBs
  uint32_t wB_mb   = (uint32_t)(data[p++] % 16) + 1;   // res B width in MBs (change)
  uint32_t hB_mb   = (uint32_t)(data[p++] % 16) + 1;   // res B height in MBs (change)
  uint32_t numRef  = (uint32_t)(data[p++] % 8);        // max_num_ref_frames
  uint32_t log2fn  = (uint32_t)(data[p++] % 4);        // log2_max_frame_num_minus4
  uint32_t mmcoType= (uint32_t)(data[p++] % 8);        // MMCO opcode (incl. invalid)
  uint32_t arg1    = (uint32_t)data[p++];              // first MMCO arg (max_long_term_frame_idx_plus1 etc.)
  uint32_t arg2    = (uint32_t)data[p++];              // second MMCO arg
  uint32_t nPframes= (uint32_t)(data[p++] % 4) + 1;    // number of long-ref-building P frames

  // Static library init on first call.
  static ISVCDecoder* s_pDecoder = nullptr;
  static bool s_init = false;
  if (!s_init) {
    s_init = true;
    if (WelsCreateDecoder(&s_pDecoder) != 0 || s_pDecoder == nullptr) {
      s_pDecoder = nullptr;
    } else {
      SDecodingParam sDecParam;
      memset(&sDecParam, 0, sizeof(sDecParam));
      // NEW ROUTE: error concealment DISABLED so WelsMarkAsRef is reached via the
      // normal (non-EC) decode path instead of MarkECFrameAsRef.
      sDecParam.eEcActiveIdc = ERROR_CON_DISABLE;
      sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
      s_pDecoder->Initialize(&sDecParam);
      int level = (int)WELS_LOG_QUIET;
      s_pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &level);
    }
  }
  if (s_pDecoder == nullptr) return 0;

  // Assemble the Annex-B stream in memory.
  const size_t STREAM_CAP = 64 * 1024;
  std::unique_ptr<uint8_t[]> stream(new uint8_t[STREAM_CAP]);
  size_t streamLen = 0;

  uint8_t rbsp[4096];

  const uint32_t spsId = 0;
  const uint32_t ppsId = 0;

  // 1) SPS(res A) + PPS + IDR (with long-term ref flag so AddLongTermToList runs).
  {
    size_t n = buildSps(rbsp, sizeof(rbsp), wA_mb - 1, hA_mb - 1, spsId, log2fn, numRef);
    appendNal(stream, streamLen, STREAM_CAP, 0x67 /*nal_ref_idc=3,type=7 SPS*/, rbsp, n);
  }
  {
    size_t n = buildPps(rbsp, sizeof(rbsp), ppsId, spsId);
    appendNal(stream, streamLen, STREAM_CAP, 0x68 /*type=8 PPS*/, rbsp, n);
  }
  {
    size_t n = buildIdrSlice(rbsp, sizeof(rbsp), 0, ppsId, log2fn,
                             /*bLongTermRef=*/true, /*idrPicId=*/0, /*pocLsb=*/0);
    appendNal(stream, streamLen, STREAM_CAP, 0x65 /*nal_ref_idc=3,type=5 IDR*/, rbsp, n);
  }

  // 2) A few P-frames marking themselves as long-term refs (MMCO_SHORT2LONG=3),
  //    building up pLongRefList entries that the later MMCO_SET_MAX_LONG scans.
  for (uint32_t i = 0; i < nPframes; i++) {
    uint32_t fn = (i + 1) & ((1u << (log2fn + 4)) - 1);
    size_t n = buildPSlice(rbsp, sizeof(rbsp), fn, ppsId, log2fn,
                           /*pocLsb=*/(2 * (i + 1)) & 0xFF,
                           /*mmcoType=*/3 /*SHORT2LONG*/,
                           /*arg1(diff_minus1)=*/0,
                           /*arg2(long_term_frame_idx)=*/i,
                           /*adaptiveMarking=*/true);
    appendNal(stream, streamLen, STREAM_CAP, 0x61 /*nal_ref_idc=3,type=1 non-IDR slice*/, rbsp, n);
  }

  // 3) SPS(res B) — resolution change forces SyncPictureResolutionExt ->
  //    WelsRequestMem -> DestroyPicBuff -> FreePicture, invalidating ref list
  //    SPicture pointers.
  {
    size_t n = buildSps(rbsp, sizeof(rbsp), wB_mb - 1, hB_mb - 1, spsId, log2fn, numRef);
    appendNal(stream, streamLen, STREAM_CAP, 0x67, rbsp, n);
  }
  {
    size_t n = buildPps(rbsp, sizeof(rbsp), ppsId, spsId);
    appendNal(stream, streamLen, STREAM_CAP, 0x68, rbsp, n);
  }

  // 4) P-slice after the resolution change carrying the fuzzer-chosen MMCO op
  //    (default case/scaffold: MMCO_SET_MAX_LONG=4) so WelsMarkAsRef scans the
  //    stale long ref list.
  {
    uint32_t fn = (nPframes + 1) & ((1u << (log2fn + 4)) - 1);
    size_t n = buildPSlice(rbsp, sizeof(rbsp), fn, ppsId, log2fn,
                           /*pocLsb=*/(2 * (nPframes + 1)) & 0xFF,
                           mmcoType, arg1, arg2,
                           /*adaptiveMarking=*/true);
    // nal_ref_idc=3 -> normal reference frame, enters WelsMarkAsRef in decode path
    appendNal(stream, streamLen, STREAM_CAP, 0x61, rbsp, n);
  }

  if (streamLen == 0) return 0;

  // Feed the whole assembled AU stream frame-by-frame via DecodeFrameNoDelay,
  // splitting on start codes (like the reference harness) so each slice is a
  // separate DecodeFrame2 call and AU boundaries are detected naturally.
  uint8_t* pData[3] = {nullptr, nullptr, nullptr};
  SBufferInfo sDstBufInfo;
  memset(&sDstBufInfo, 0, sizeof(sDstBufInfo));

  const uint8_t* buf = stream.get();
  size_t pos = 0;
  while (pos < streamLen) {
    // find next start code after current one
    size_t nextStart = streamLen;
    for (size_t i = pos + 3; i + 3 < streamLen; i++) {
      if (buf[i] == 0 && buf[i + 1] == 0 && buf[i + 2] == 0 && buf[i + 3] == 1) {
        nextStart = i;
        break;
      }
    }
    size_t chunkLen = nextStart - pos;
    if (chunkLen == 0) break;
    s_pDecoder->DecodeFrameNoDelay(buf + pos, (int)chunkLen, pData, &sDstBufInfo);
    pos = nextStart;
  }

  // flush
  int eos = 1;
  s_pDecoder->SetOption(DECODER_OPTION_END_OF_STREAM, &eos);
  s_pDecoder->DecodeFrameNoDelay(nullptr, 0, pData, &sDstBufInfo);

  return 0;
}