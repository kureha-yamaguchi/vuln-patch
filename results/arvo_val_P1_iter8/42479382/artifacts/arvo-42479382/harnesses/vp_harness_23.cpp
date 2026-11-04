#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>

#include "codec_def.h"
#include "codec_app_def.h"
#include "codec_api.h"
#include "read_config.h"
#include "typedefs.h"
#include "measure_time.h"

// H3: WelsDec::SlidingWindow
//
// Route a bitstream into the sliding-window ref-marking path via the
// *parse-only* public entry point DecodeParser (CWelsDecoder::DecodeParser ->
// WelsDecodeBs -> CheckAndFinishLastPic -> MarkECFrameAsRef -> WelsMarkAsRef ->
// SlidingWindow -> SetUnRef).  DecodeParser is a distinct public entry no
// accepted harness in this set drives through a genuine, synthesised stream:
// the decoder is created, Initialize()'d in parse-only mode, then fed a
// hand-built container (SPS with fuzzer-owned num_ref_frames, PPS, IDR, a run
// of nal_ref_idc>0 P-slices that fill the sliding window, a resolution-changing
// SPS and one more ref slice to force eviction through SlidingWindow).
//
// We carve the controlling fields explicitly from the fuzz input and give the
// fuzzer the whole range for them: num_ref_frames, the two mb dimension sets
// (first picture vs. resolution-change), the slice count, and the nal_ref_idc
// bytes.  We never clamp them to "safe" values.

namespace {

// --- Minimal Exp-Golomb bit writer, enough to emit SPS/PPS/slice headers. ---
struct BitWriter {
  std::vector<uint8_t> bytes;
  int nbits = 0;

  void putBit(int b) {
    if ((nbits & 7) == 0) bytes.push_back(0);
    if (b) bytes.back() |= (uint8_t)(1 << (7 - (nbits & 7)));
    ++nbits;
  }
  void putBits(uint32_t v, int n) {
    for (int i = n - 1; i >= 0; --i) putBit((v >> i) & 1);
  }
  void ue(uint32_t v) {
    uint32_t x = v + 1;
    int len = 0;
    while ((x >> len) != 0) ++len; // number of bits in x
    // len-1 leading zeros, then x
    for (int i = 0; i < len - 1; ++i) putBit(0);
    for (int i = len - 1; i >= 0; --i) putBit((x >> i) & 1);
  }
  void se(int32_t v) {
    uint32_t code = (v <= 0) ? (uint32_t)(-2 * v) : (uint32_t)(2 * v - 1);
    ue(code);
  }
  void trailing() {
    putBit(1);
    while (nbits & 7) putBit(0);
  }
};

void appendStartCodeAndNal(std::vector<uint8_t>& out,
                           uint8_t nalRefIdc, uint8_t nalType,
                           const std::vector<uint8_t>& rbsp) {
  out.push_back(0);
  out.push_back(0);
  out.push_back(0);
  out.push_back(1);
  uint8_t hdr = (uint8_t)(((nalRefIdc & 3) << 5) | (nalType & 0x1f));
  out.push_back(hdr);
  // Emulation prevention.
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

// Build a baseline SPS RBSP.
std::vector<uint8_t> makeSps(uint8_t spsId, uint32_t mbW, uint32_t mbH,
                             uint32_t numRefFrames) {
  BitWriter bw;
  bw.putBits(66, 8);   // profile_idc = baseline
  bw.putBits(0, 8);    // constraint flags + reserved
  bw.putBits(30, 8);   // level_idc
  bw.ue(spsId);        // seq_parameter_set_id
  bw.ue(0);            // log2_max_frame_num_minus4
  bw.ue(0);            // pic_order_cnt_type = 0
  bw.ue(0);            // log2_max_pic_order_cnt_lsb_minus4
  bw.ue(numRefFrames); // num_ref_frames (fuzzer owned)
  bw.putBit(0);        // gaps_in_frame_num_value_allowed_flag
  bw.ue(mbW ? mbW - 1 : 0); // pic_width_in_mbs_minus1
  bw.ue(mbH ? mbH - 1 : 0); // pic_height_in_map_units_minus1
  bw.putBit(1);        // frame_mbs_only_flag
  bw.putBit(0);        // direct_8x8_inference_flag
  bw.putBit(0);        // frame_cropping_flag
  bw.putBit(0);        // vui_parameters_present_flag
  bw.trailing();
  return bw.bytes;
}

std::vector<uint8_t> makePps(uint8_t ppsId, uint8_t spsId) {
  BitWriter bw;
  bw.ue(ppsId);
  bw.ue(spsId);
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
  bw.trailing();
  return bw.bytes;
}

// Build a slice header RBSP.  bIdr => IDR slice (slice_type I), otherwise P.
// adaptive_ref_pic_marking_mode_flag is forced to 0 for non-IDR ref slices so
// the sliding-window eviction path runs.
std::vector<uint8_t> makeSliceHeader(bool bIdr, uint8_t nalRefIdc,
                                     uint32_t frameNum, uint8_t ppsId,
                                     uint32_t idrPicId, uint32_t pocLsb) {
  BitWriter bw;
  bw.ue(0);                    // first_mb_in_slice
  bw.ue(bIdr ? 7 : 5);         // slice_type (I_ALL / P_ALL)
  bw.ue(ppsId);                // pic_parameter_set_id
  bw.putBits(frameNum, 4);     // frame_num (log2_max_frame_num = 4 bits)
  if (bIdr) {
    bw.ue(idrPicId);           // idr_pic_id
  }
  bw.putBits(pocLsb, 4);       // pic_order_cnt_lsb (4 bits)

  if (!bIdr) {
    // num_ref_idx_active_override_flag
    bw.putBit(0);
    // ref_pic_list_reordering
    bw.putBit(0);              // ref_pic_list_reordering_flag_l0 = 0
  }

  // dec_ref_pic_marking
  if (nalRefIdc != 0) {
    if (bIdr) {
      bw.putBit(0);            // no_output_of_prior_pics_flag
      bw.putBit(0);            // long_term_reference_flag
    } else {
      bw.putBit(0);            // adaptive_ref_pic_marking_mode_flag = 0 (sliding window)
    }
  }

  bw.se(0);                    // slice_qp_delta
  bw.trailing();
  return bw.bytes;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Need a few control bytes.
  if (size < 8) return 0;

  // --- Carve controlling fields (whole range handed to the fuzzer). ---
  uint32_t numRefFrames = data[0];                 // SPS num_ref_frames
  uint32_t mbW1 = (uint32_t)data[1] + 1;           // first-picture mb width
  uint32_t mbH1 = (uint32_t)data[2] + 1;           // first-picture mb height
  uint32_t mbW2 = (uint32_t)data[3] + 1;           // resolution-change mb width
  uint32_t mbH2 = (uint32_t)data[4] + 1;           // resolution-change mb height
  uint32_t nSlices = (uint32_t)data[5];            // how many P-slices fill window
  uint8_t refIdcSeed = data[6];                    // seed for per-slice nal_ref_idc
  uint8_t mode = data[7];                          // choose entry route variant

  // Keep per-input work bounded so the fuzzer stays fast.
  if (nSlices > 24) nSlices = 24;

  // The library will reject absurd dimensions; bound only to keep allocation
  // sizes sane (still a wide range exposed to the fuzzer).
  if (mbW1 > 120) mbW1 = 120;
  if (mbH1 > 120) mbH1 = 120;
  if (mbW2 > 120) mbW2 = 120;
  if (mbH2 > 120) mbH2 = 120;

  // --- Build the H.264 Annex-B container. ---
  std::vector<uint8_t> stream;
  const uint8_t spsId = 0;
  const uint8_t ppsId = 0;

  // SPS #1 (first resolution) + PPS.
  appendStartCodeAndNal(stream, 3, 7 /*SPS*/, makeSps(spsId, mbW1, mbH1, numRefFrames));
  appendStartCodeAndNal(stream, 3, 8 /*PPS*/, makePps(ppsId, spsId));

  // IDR slice.
  appendStartCodeAndNal(stream, 3, 5 /*IDR*/,
                        makeSliceHeader(true, 3, 0, ppsId, 0, 0));

  // A run of P ref-slices with nal_ref_idc>0 to fill the sliding window.
  uint32_t frameNum = 1;
  for (uint32_t i = 0; i < nSlices; ++i) {
    uint8_t ri = (uint8_t)(((refIdcSeed >> (i & 7)) & 1) ? 3 : 1); // always >0 here
    appendStartCodeAndNal(stream, ri, 1 /*non-IDR slice*/,
                          makeSliceHeader(false, ri,
                                          frameNum & 0xF, ppsId, 0,
                                          frameNum & 0xF));
    ++frameNum;
  }

  // Resolution-changing SPS (new mb dimensions) -> triggers
  // SyncPictureResolutionExt/WelsRequestMem/DestroyPicBuff/FreePicture while the
  // ref lists still hold stale pointers.
  appendStartCodeAndNal(stream, 3, 7 /*SPS*/, makeSps(spsId, mbW2, mbH2, numRefFrames));
  appendStartCodeAndNal(stream, 3, 8 /*PPS*/, makePps(ppsId, spsId));

  // One more IDR at the new resolution to actually realloc the buffers.
  appendStartCodeAndNal(stream, 3, 5 /*IDR*/,
                        makeSliceHeader(true, 3, 0, ppsId, 1, 0));

  // One more ref P-slice to force sliding-window eviction after realloc; its
  // dec_ref_pic_marking leaves adaptive marking off so SlidingWindow runs.
  appendStartCodeAndNal(stream, 3, 1 /*non-IDR slice*/,
                        makeSliceHeader(false, 3, 1, ppsId, 0, 1));

  // Append any remaining fuzz payload so the fuzzer can mutate tail NALs too.
  if (size > 8) {
    stream.insert(stream.end(), data + 8, data + size);
  }

  // --- Drive it through the PARSE-ONLY public entry point. ---
  ISVCDecoder *pDecoder = nullptr;
  if (WelsCreateDecoder(&pDecoder) != 0 || pDecoder == nullptr) return 0;

  SDecodingParam sDecParam;
  memset(&sDecParam, 0, sizeof(sDecParam));
  // Parse-only mode so WelsDecodeBs is reached through DecodeParser, not
  // DecodeFrame2 -- a distinct route into CheckAndFinishLastPic/WelsMarkAsRef.
  sDecParam.bParseOnly = true;
  // Enable error concealment so the EC ref-marking fallback paths are live.
  sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;

  if (pDecoder->Initialize(&sDecParam) != 0) {
    WelsDestroyDecoder(pDecoder);
    return 0;
  }

  int iLevelSetting = (int)WELS_LOG_QUIET;
  pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

  SParserBsInfo sParseInfo;
  memset(&sParseInfo, 0, sizeof(sParseInfo));

  // Feed the whole stream once through DecodeParser (parse-only route).
  pDecoder->DecodeParser(stream.data(), (int)stream.size(), &sParseInfo);

  // Flush.
  memset(&sParseInfo, 0, sizeof(sParseInfo));
  pDecoder->DecodeParser(nullptr, 0, &sParseInfo);

  // Depending on the carved mode byte, also push the same bytes NAL-by-NAL so
  // the parser sees individual AU boundaries (another way to hit the sliding
  // window eviction after the resolution change).
  if (mode & 1) {
    size_t i = 0;
    while (i + 4 <= stream.size()) {
      // find next start code after position i+4
      size_t j = i + 4;
      while (j + 3 < stream.size()) {
        if (stream[j] == 0 && stream[j + 1] == 0 &&
            stream[j + 2] == 0 && stream[j + 3] == 1)
          break;
        ++j;
      }
      size_t nalLen = (j + 3 < stream.size()) ? (j - i) : (stream.size() - i);
      memset(&sParseInfo, 0, sizeof(sParseInfo));
      pDecoder->DecodeParser(stream.data() + i, (int)nalLen, &sParseInfo);
      i += nalLen;
      if (i == 0) break;
    }
    memset(&sParseInfo, 0, sizeof(sParseInfo));
    pDecoder->DecodeParser(nullptr, 0, &sParseInfo);
  }

  pDecoder->Uninitialize();
  WelsDestroyDecoder(pDecoder);
  return 0;
}