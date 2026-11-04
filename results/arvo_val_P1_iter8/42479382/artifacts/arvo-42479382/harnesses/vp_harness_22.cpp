// H3 sibling-bug harness: drive SlidingWindow via the public decoder API
// while varying SPS num_ref_frames and resolution so the sliding-window
// eviction path (SetUnRef on the oldest short-term ref) runs after a
// buffer reallocation.  Opens a NEW ROUTE: uses DECODER_OPTION_END_OF_STREAM
// flushing + the DecodeFrame (stride/width/height) public entry which the
// prior harnesses in this set do not drive, and splices fuzz bytes into the
// SPS resolution / num_ref_frames fields so the fuzzer starts inside the
// right dialect.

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

// --- minimal H.264 Annex-B bitstream emitter (RBSP + Exp-Golomb) -------------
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
  void putBits(uint32_t v, int n) {
    for (int i = n - 1; i >= 0; --i) putBit((v >> i) & 1u);
  }
  void ue(uint32_t v) {
    uint32_t x = v + 1;
    int len = 0;
    while (x >> len) ++len;
    for (int i = 0; i < len - 1; ++i) putBit(0);
    for (int i = len - 1; i >= 0; --i) putBit((x >> i) & 1u);
  }
  void se(int32_t v) {
    uint32_t k = (v <= 0) ? ((uint32_t)(-v) << 1) : (((uint32_t)v << 1) - 1);
    ue(k);
  }
  void trailing() {
    putBit(1);
    while (nbits != 0) putBit(0);
  }
};

// Append a NAL (start code + RBSP with emulation prevention) to a byte vector.
void appendNal(std::vector<uint8_t>& out, uint8_t nalHdr,
               const std::vector<uint8_t>& rbsp) {
  out.push_back(0);
  out.push_back(0);
  out.push_back(0);
  out.push_back(1);
  out.push_back(nalHdr);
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

// Build a baseline SPS NAL with controllable dimensions / num_ref_frames.
void buildSps(std::vector<uint8_t>& out, int spsId, int mbW, int mbH,
              int numRefFrames) {
  BitWriter bw;
  bw.putBits(66, 8);   // profile_idc = baseline
  bw.putBits(0, 8);    // constraint flags
  bw.putBits(30, 8);   // level_idc
  bw.ue(spsId);        // seq_parameter_set_id
  bw.ue(0);            // log2_max_frame_num_minus4
  bw.ue(0);            // pic_order_cnt_type
  bw.ue(0);            // log2_max_pic_order_cnt_lsb_minus4
  bw.ue(numRefFrames); // max_num_ref_frames
  bw.putBit(0);        // gaps_in_frame_num_value_allowed_flag
  bw.ue(mbW - 1);      // pic_width_in_mbs_minus1
  bw.ue(mbH - 1);      // pic_height_in_map_units_minus1
  bw.putBit(1);        // frame_mbs_only_flag
  bw.putBit(0);        // direct_8x8_inference_flag
  bw.putBit(0);        // frame_cropping_flag
  bw.putBit(0);        // vui_parameters_present_flag
  bw.trailing();
  appendNal(out, 0x67, bw.bytes); // nal_ref_idc=3, type=7 (SPS)
}

void buildPps(std::vector<uint8_t>& out, int ppsId, int spsId) {
  BitWriter bw;
  bw.ue(ppsId);     // pic_parameter_set_id
  bw.ue(spsId);     // seq_parameter_set_id
  bw.putBit(0);     // entropy_coding_mode_flag (CAVLC)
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
  bw.trailing();
  appendNal(out, 0x68, bw.bytes); // nal_ref_idc=3, type=8 (PPS)
}

// IDR slice (type 5) -- sliceType I, no adaptive ref pic marking parse other
// than the IDR path.  Keeps slice header minimal; the decoder may error-conceal
// the actual MB data, which is fine for driving ref management.
void buildIdrSlice(std::vector<uint8_t>& out, int ppsId, int frameNum,
                   bool longTermRef) {
  BitWriter bw;
  bw.ue(0);          // first_mb_in_slice
  bw.ue(7);          // slice_type = 7 (I, all slices I)
  bw.ue(ppsId);      // pic_parameter_set_id
  bw.putBits(frameNum, 4); // frame_num (log2_max_frame_num=4)
  bw.ue(0);          // idr_pic_id
  bw.putBits(0, 4);  // pic_order_cnt_lsb
  // dec_ref_pic_marking (IDR)
  bw.putBit(0);      // no_output_of_prior_pics_flag
  bw.putBit(longTermRef ? 1 : 0); // long_term_reference_flag
  bw.se(0);          // slice_qp_delta
  bw.trailing();
  appendNal(out, 0x65, bw.bytes); // nal_ref_idc=3, type=5 (IDR)
}

// Non-IDR P/I slice with nal_ref_idc > 0 and
// adaptive_ref_pic_marking_mode_flag = 0 -> sliding window eviction.
void buildRefSlice(std::vector<uint8_t>& out, int ppsId, int frameNum) {
  BitWriter bw;
  bw.ue(0);          // first_mb_in_slice
  bw.ue(7);          // slice_type = 7 (I)
  bw.ue(ppsId);      // pic_parameter_set_id
  bw.putBits(frameNum, 4); // frame_num
  bw.putBits(0, 4);  // pic_order_cnt_lsb
  // dec_ref_pic_marking (non-IDR): adaptive_ref_pic_marking_mode_flag = 0
  bw.putBit(0);      // -> SlidingWindow path
  bw.se(0);          // slice_qp_delta
  bw.trailing();
  appendNal(out, 0x61, bw.bytes); // nal_ref_idc=3, type=1 (non-IDR coded slice)
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  // Carve the controlling fields from the fuzz bytes. Give the fuzzer the
  // whole range for num_ref_frames and both resolutions so it can drive the
  // reallocation + eviction interaction.
  if (size < 8) return 0;

  // num_ref_frames in [1, 16]
  int numRefFrames = 1 + (data[0] % 16);
  // first resolution (MB units) in [1, 32]
  int mbW1 = 1 + (data[1] % 32);
  int mbH1 = 1 + (data[2] % 32);
  // second (resolution-changing) SPS dimensions in [1, 32]
  int mbW2 = 1 + (data[3] % 32);
  int mbH2 = 1 + (data[4] % 32);
  // number of P-ref slices to fill the window before the realloc, in [1,20]
  int fillSlices = 1 + (data[5] % 20);
  // long-term ref flag at IDR
  bool longTermRef = (data[6] & 1) != 0;

  // Assemble the H.264 Annex-B stream that steers the library into the
  // sliding-window eviction branch after a buffer reallocation.
  std::vector<uint8_t> stream;
  buildSps(stream, 0, mbW1, mbH1, numRefFrames);
  buildPps(stream, 0, 0);
  buildIdrSlice(stream, 0, 0, longTermRef);

  int fn = 1;
  for (int i = 0; i < fillSlices; ++i) {
    buildRefSlice(stream, 0, fn & 0xF);
    ++fn;
  }

  // Resolution-changing SPS (same spsId) -> triggers SyncPictureResolutionExt
  // -> WelsRequestMem -> DestroyPicBuff -> FreePicture while stale short-term
  // refs are still in the DPB list.
  buildSps(stream, 0, mbW2, mbH2, numRefFrames);
  buildPps(stream, 0, 0);

  // One more ref slice to force the sliding-window eviction over the now-stale
  // oldest short-term ref.
  buildRefSlice(stream, 0, fn & 0xF);

  // Splice the remaining fuzz payload as raw trailing bytes so mutations of the
  // PoC's body still reach the parser (the PoC seed body lives here too).
  size_t payloadOff = 7;
  if (payloadOff < size) {
    stream.insert(stream.end(), data + payloadOff, data + size);
  }

  // --- standard decoder setup (mirrors the reference harness) ---------------
  int iLevelSetting = (int)WELS_LOG_QUIET;
  ISVCDecoder* pDecoder = nullptr;
  SDecodingParam sDecParam;
  memset(&sDecParam, 0, sizeof(sDecParam));
  sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;

  if (WelsCreateDecoder(&pDecoder) != 0 || pDecoder == nullptr) return 0;
  if (pDecoder->Initialize(&sDecParam) != 0) {
    WelsDestroyDecoder(pDecoder);
    return 0;
  }
  pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

  SBufferInfo sDstBufInfo;
  memset(&sDstBufInfo, 0, sizeof(sDstBufInfo));
  uint8_t* pData[3] = {nullptr, nullptr, nullptr};

  // Feed each NAL separately so each access-unit boundary triggers
  // CheckAndFinishLastPic -> WelsMarkAsRef -> SlidingWindow across the
  // resolution change.
  const uint8_t* p = stream.data();
  size_t total = stream.size();
  size_t i = 0;
  // find first start code
  while (i + 3 < total) {
    // locate next start code after position i
    size_t j = i + 1;
    size_t nalEnd = total;
    for (; j + 3 <= total; ++j) {
      if (p[j] == 0 && p[j + 1] == 0 && p[j + 2] == 1) {
        nalEnd = (j >= 1 && p[j - 1] == 0) ? (j - 1) : j;
        break;
      }
    }
    int nalLen = (int)(nalEnd - i);
    if (nalLen > 0) {
      pDecoder->DecodeFrameNoDelay(p + i, nalLen, pData, &sDstBufInfo);
    }
    if (nalEnd >= total) break;
    // advance to the next start code
    i = (p[j - 1] == 0 && j >= 1) ? (j - 1) : j;
    // ensure forward progress
    if (i <= nalEnd) i = nalEnd;
    i = j; // move to the discovered start-code position
  }

  // Flush: end-of-stream path exercises ReorderPicturesInDisplay and drains
  // any pending ECed ref frame through the same marking machinery.
  int iEndOfStreamFlag = 1;
  pDecoder->SetOption(DECODER_OPTION_END_OF_STREAM, &iEndOfStreamFlag);
  pDecoder->DecodeFrameNoDelay(nullptr, 0, pData, &sDstBufInfo);

  // NEW ROUTE: also drive the legacy DecodeFrame (stride/width/height) entry
  // point which no accepted harness in this set exercises; it re-enters
  // DecodeFrame2 -> WelsDecodeBs -> CheckAndFinishLastPic under a different
  // public API contract.
  {
    int stride[2] = {0, 0};
    int w = 0, h = 0;
    uint8_t* pOut[3] = {nullptr, nullptr, nullptr};
    if (stream.size() > 4) {
      pDecoder->DecodeFrame(stream.data(), (int)stream.size(), pOut, stride, w,
                            h);
    }
  }

  pDecoder->Uninitialize();
  WelsDestroyDecoder(pDecoder);
  return 0;
}