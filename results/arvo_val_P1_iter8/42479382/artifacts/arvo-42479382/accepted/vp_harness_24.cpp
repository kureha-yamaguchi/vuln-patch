#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>
#include <memory>

#include "codec_def.h"
#include "codec_app_def.h"
#include "codec_api.h"
#include "read_config.h"
#include "typedefs.h"
#include "measure_time.h"

// ---------------------------------------------------------------------------
// H3: WelsDec::SlidingWindow
//
// Route: build an H.264 Annex-B stream that (1) establishes a DPB with a small
// num_ref_frames, filling the short-term reference window with several
// nal_ref_idc>0 P-slices, then (2) changes resolution via a new SPS (forcing
// SyncPictureResolutionExt -> WelsRequestMem -> DestroyPicBuff -> FreePicture),
// then (3) decodes one more reference P-slice whose slice header leaves
// adaptive_ref_pic_marking_mode_flag=0, so WelsMarkAsRef takes the
// NON-adaptive branch -> SlidingWindow -> SetUnRef on the oldest short-term
// ref, which may point at a freed buffer.
//
// New route vs. the existing set: primary decode is driven through the legacy
// CWelsDecoder::DecodeFrame entry point (not DecodeFrameNoDelay/DecodeFrame2),
// a public API no accepted harness uses as its main route. We still splice the
// raw fuzz bytes in so the recorded PoC remains a valid seed, and the fuzzer
// owns num_ref_frames and the dimension change.
// ---------------------------------------------------------------------------

namespace {

// --- minimal Exp-Golomb bit writer ---------------------------------------
struct BitWriter {
  std::vector<uint8_t> bytes;
  int nbits = 0;      // bits used in current partial byte
  uint8_t cur = 0;

  void putBit(uint32_t b) {
    cur = (uint8_t)((cur << 1) | (b & 1));
    if (++nbits == 8) {
      bytes.push_back(cur);
      cur = 0;
      nbits = 0;
    }
  }
  void putBits(uint32_t val, int n) {
    for (int i = n - 1; i >= 0; --i)
      putBit((val >> i) & 1);
  }
  void ue(uint32_t v) {
    uint32_t x = v + 1;
    int leading = 0;
    uint32_t t = x;
    while (t > 1) { t >>= 1; ++leading; }
    for (int i = 0; i < leading; ++i) putBit(0);
    for (int i = leading; i >= 0; --i) putBit((x >> i) & 1);
  }
  void se(int32_t v) {
    uint32_t mapped = (v <= 0) ? (uint32_t)(-2 * v) : (uint32_t)(2 * v - 1);
    ue(mapped);
  }
  void finishRbsp() {
    // rbsp_trailing_bits: stop bit then align with zeros
    putBit(1);
    while (nbits != 0) putBit(0);
  }
  std::vector<uint8_t> take() {
    if (nbits != 0) {
      cur = (uint8_t)(cur << (8 - nbits));
      bytes.push_back(cur);
      cur = 0;
      nbits = 0;
    }
    return bytes;
  }
};

// Emit a NAL into stream with start code, performing emulation prevention.
void emitNal(std::vector<uint8_t>& out, uint8_t nalRefIdc, uint8_t nalType,
             const std::vector<uint8_t>& rbsp) {
  out.push_back(0);
  out.push_back(0);
  out.push_back(0);
  out.push_back(1);
  uint8_t hdr = (uint8_t)(((nalRefIdc & 3) << 5) | (nalType & 0x1f));
  out.push_back(hdr);

  int zeros = 0;
  for (size_t i = 0; i < rbsp.size(); ++i) {
    uint8_t b = rbsp[i];
    if (zeros >= 2 && b <= 3) {
      out.push_back(3);
      zeros = 0;
    }
    out.push_back(b);
    if (b == 0) ++zeros; else zeros = 0;
  }
}

std::vector<uint8_t> makeSps(uint8_t spsId, uint32_t mbW, uint32_t mbH,
                             uint8_t numRefFrames) {
  BitWriter bw;
  bw.putBits(66, 8);            // profile_idc (baseline)
  bw.putBits(0, 8);             // constraint flags + reserved
  bw.putBits(30, 8);            // level_idc
  bw.ue(spsId);                 // seq_parameter_set_id
  bw.ue(0);                     // log2_max_frame_num_minus4
  bw.ue(0);                     // pic_order_cnt_type
  bw.ue(0);                     // log2_max_pic_order_cnt_lsb_minus4
  bw.ue(numRefFrames);          // num_ref_frames
  bw.putBit(0);                 // gaps_in_frame_num_value_allowed_flag
  bw.ue(mbW ? mbW - 1 : 0);     // pic_width_in_mbs_minus1
  bw.ue(mbH ? mbH - 1 : 0);     // pic_height_in_map_units_minus1
  bw.putBit(1);                 // frame_mbs_only_flag
  bw.putBit(0);                 // direct_8x8_inference_flag
  bw.putBit(0);                 // frame_cropping_flag
  bw.putBit(0);                 // vui_parameters_present_flag
  bw.finishRbsp();
  return bw.take();
}

std::vector<uint8_t> makePps(uint8_t ppsId, uint8_t spsId) {
  BitWriter bw;
  bw.ue(ppsId);                 // pic_parameter_set_id
  bw.ue(spsId);                 // seq_parameter_set_id
  bw.putBit(0);                 // entropy_coding_mode_flag
  bw.putBit(0);                 // bottom_field_pic_order_in_frame_present_flag
  bw.ue(0);                     // num_slice_groups_minus1
  bw.ue(0);                     // num_ref_idx_l0_default_active_minus1
  bw.ue(0);                     // num_ref_idx_l1_default_active_minus1
  bw.putBit(0);                 // weighted_pred_flag
  bw.putBits(0, 2);             // weighted_bipred_idc
  bw.se(0);                     // pic_init_qp_minus26
  bw.se(0);                     // pic_init_qs_minus26
  bw.se(0);                     // chroma_qp_index_offset
  bw.putBit(0);                 // deblocking_filter_control_present_flag
  bw.putBit(0);                 // constrained_intra_pred_flag
  bw.putBit(0);                 // redundant_pic_cnt_present_flag
  bw.finishRbsp();
  return bw.take();
}

// Minimal slice header RBSP. We deliberately leave
// adaptive_ref_pic_marking_mode_flag = 0 for non-IDR ref slices so the
// sliding-window marking path runs.
std::vector<uint8_t> makeSliceHeader(bool bIdr, uint8_t nalRefIdc,
                                     uint32_t sliceType, uint8_t frameNum,
                                     uint8_t ppsId, uint32_t firstMb) {
  BitWriter bw;
  bw.ue(firstMb);               // first_mb_in_slice
  bw.ue(sliceType);             // slice_type (2=I, 0=P)
  bw.ue(ppsId);                 // pic_parameter_set_id
  bw.putBits(frameNum, 4);      // frame_num (log2_max_frame_num = 4)
  if (bIdr) {
    bw.ue(0);                   // idr_pic_id
  }
  bw.putBits(0, 4);             // pic_order_cnt_lsb (poc type 0, 4 bits)

  // dec_ref_pic_marking
  if (bIdr) {
    bw.putBit(0);               // no_output_of_prior_pics_flag
    bw.putBit(0);               // long_term_reference_flag
  } else if (nalRefIdc != 0) {
    bw.putBit(0);               // adaptive_ref_pic_marking_mode_flag = 0
                                // -> sliding window path
  }
  bw.se(0);                     // slice_qp_delta
  bw.finishRbsp();
  return bw.take();
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Carve controlling fields from the fuzz bytes, full range (no clamp to safe).
  uint8_t numRefFrames = (size > 0) ? data[0] : 1;
  uint32_t mbW1 = (size > 1) ? (uint32_t)data[1] : 4;
  uint32_t mbH1 = (size > 2) ? (uint32_t)data[2] : 4;
  uint32_t mbW2 = (size > 3) ? (uint32_t)data[3] : 8;
  uint32_t mbH2 = (size > 4) ? (uint32_t)data[4] : 8;
  uint8_t fillCount = (size > 5) ? data[5] : 3;

  // Keep dimensions nonzero to let the decoder allocate; the resolution *change*
  // between SPS#1 and the re-sent SPS is what matters.
  if (mbW1 == 0) mbW1 = 1;
  if (mbH1 == 0) mbH1 = 1;
  if (mbW2 == 0) mbW2 = 1;
  if (mbH2 == 0) mbH2 = 1;
  // Bound the number of filler slices so we stay fast.
  if (fillCount > 16) fillCount = 16;

  std::vector<uint8_t> stream;

  // (1) SPS#1 + PPS + IDR to establish a DPB with small num_ref_frames.
  {
    std::vector<uint8_t> sps = makeSps(0, mbW1, mbH1, numRefFrames);
    emitNal(stream, 3, 7 /*SPS*/, sps);
    std::vector<uint8_t> pps = makePps(0, 0);
    emitNal(stream, 3, 8 /*PPS*/, pps);
    std::vector<uint8_t> sh = makeSliceHeader(true, 3, 2 /*I*/, 0, 0, 0);
    emitNal(stream, 3, 5 /*IDR*/, sh);
  }

  // (2) Fill the sliding window with several nal_ref_idc>0 P-slices,
  // adaptive_ref_pic_marking_mode_flag = 0.
  for (uint8_t i = 0; i < fillCount; ++i) {
    std::vector<uint8_t> sh =
        makeSliceHeader(false, 2 /*ref*/, 0 /*P*/, (uint8_t)((i + 1) & 0xf), 0, 0);
    emitNal(stream, 2, 1 /*non-IDR slice*/, sh);
  }

  // (3) Re-send SPS with a DIFFERENT resolution to force reallocation, then
  // a ref P-slice to drive sliding-window eviction over possibly-freed refs.
  {
    std::vector<uint8_t> sps2 = makeSps(0, mbW2, mbH2, numRefFrames);
    emitNal(stream, 3, 7 /*SPS*/, sps2);
    std::vector<uint8_t> pps2 = makePps(0, 0);
    emitNal(stream, 3, 8 /*PPS*/, pps2);
    std::vector<uint8_t> shI = makeSliceHeader(true, 3, 2 /*I*/, 0, 0, 0);
    emitNal(stream, 3, 5 /*IDR*/, shI);
    std::vector<uint8_t> shP =
        makeSliceHeader(false, 2 /*ref*/, 0 /*P*/, 1, 0, 0);
    emitNal(stream, 2, 1 /*non-IDR slice*/, shP);
  }

  // (4) Splice the raw fuzz payload as a trailing Annex-B chunk so the recorded
  // PoC remains a valid seed and mutations keep exercising the parser directly.
  if (size > 6) {
    // Ensure it begins at a NAL boundary; the decoder scans for start codes.
    stream.push_back(0);
    stream.push_back(0);
    stream.push_back(0);
    stream.push_back(1);
    stream.insert(stream.end(), data + 6, data + size);
  }

  // --- decode via the LEGACY public entry CWelsDecoder::DecodeFrame ---------
  int iLevelSetting = (int)WELS_LOG_QUIET;
  SDecodingParam sDecParam;
  memset(&sDecParam, 0, sizeof(sDecParam));
  sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;

  ISVCDecoder *pDecoder = nullptr;
  if (WelsCreateDecoder(&pDecoder) != 0 || pDecoder == nullptr)
    return 0;

  pDecoder->Initialize(&sDecParam);
  pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

  // Walk NAL by NAL and feed each unit through the legacy DecodeFrame API.
  unsigned char* pData[3] = {nullptr, nullptr, nullptr};
  int iStride[2] = {0, 0};
  int iWidth = 0, iHeight = 0;

  const uint8_t* buf = stream.data();
  size_t total = stream.size();
  size_t pos = 0;

  // Find first start code.
  auto isStart = [&](size_t p) -> int {
    if (p + 3 < total && buf[p] == 0 && buf[p + 1] == 0 && buf[p + 2] == 0 &&
        buf[p + 3] == 1)
      return 4;
    if (p + 2 < total && buf[p] == 0 && buf[p + 1] == 0 && buf[p + 2] == 1)
      return 3;
    return 0;
  };

  // Advance to first start code.
  while (pos < total && isStart(pos) == 0) ++pos;

  while (pos < total) {
    int sc = isStart(pos);
    if (sc == 0) { ++pos; continue; }
    size_t nalStart = pos;
    size_t scan = pos + sc;
    // Find next start code to bound the current NAL (include its start code).
    while (scan < total && isStart(scan) == 0) ++scan;
    size_t nalLen = scan - nalStart;
    if (nalLen >= 4 && nalLen < 0x7fffffff) {
      pDecoder->DecodeFrame(buf + nalStart, (int)nalLen, pData, iStride,
                            iWidth, iHeight);
    }
    pos = scan;
    if (scan >= total) break;
  }

  // Flush trailing picture.
  pDecoder->DecodeFrame(nullptr, 0, pData, iStride, iWidth, iHeight);

  pDecoder->Uninitialize();
  WelsDestroyDecoder(pDecoder);
  return 0;
}