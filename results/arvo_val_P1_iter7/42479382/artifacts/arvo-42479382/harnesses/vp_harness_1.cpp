// Sibling-bug harness for H2: WelsDec::RemainOneBufferInDpbForEC
//
// Root cause: after a resolution change (SyncPictureResolutionExt -> WelsRequestMem
// -> DestroyPicBuff -> FreePicture) the SPicture buffers are freed while stale
// pointers remain reachable from the reference lists. When MMCO returns an error
// under EC mode, WelsMarkAsRef falls into RemainOneBufferInDpbForEC which calls
// WelsDelLongFromListSetUnref/SetUnRef on those stale list entries -> UAF.
//
// This harness keeps the reference target's bytes-to-API mapping (feed Annex-B
// NAL-split slices to DecodeFrameNoDelay with EC enabled) so the recorded PoC
// remains a valid seed, and then explores the MMCO-error-under-EC path by
// splicing fuzz-controlled MMCO opcodes / long-term-idx fields and resolution
// deltas into a scaffolded SPS(A)+IDR , SPS(B)+P(adaptive marking) stream that
// is prepended to the fuzzed payload. libFuzzer owns the controlling fields.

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

// --- tiny Annex-B / RBSP bit writer ------------------------------------------
namespace {

struct BitW {
  std::vector<uint8_t> bytes;
  uint32_t cur = 0;
  int nbits = 0;

  void bit(uint32_t b) {
    cur = (cur << 1) | (b & 1u);
    if (++nbits == 8) {
      bytes.push_back((uint8_t)cur);
      cur = 0;
      nbits = 0;
    }
  }
  void u(uint32_t val, int n) {
    for (int i = n - 1; i >= 0; --i) bit((val >> i) & 1u);
  }
  void ue(uint32_t val) {
    // Exp-Golomb
    uint32_t v = val + 1;
    int len = 0;
    uint32_t t = v;
    while (t) { ++len; t >>= 1; }
    for (int i = 0; i < len - 1; ++i) bit(0);
    for (int i = len - 1; i >= 0; --i) bit((v >> i) & 1u);
  }
  void se(int32_t val) {
    uint32_t c = val <= 0 ? (uint32_t)(-2 * val) : (uint32_t)(2 * val - 1);
    ue(c);
  }
  void align_rbsp_trailing() {
    bit(1);
    while (nbits != 0) bit(0);
  }
  std::vector<uint8_t> rbsp() {
    if (nbits != 0) {
      // flush remaining
      while (nbits != 0) bit(0);
    }
    return bytes;
  }
};

// emulate emulation-prevention insertion and prepend start code
void append_annexb(std::vector<uint8_t>& out, uint8_t nal_hdr,
                   const std::vector<uint8_t>& rbsp) {
  out.push_back(0);
  out.push_back(0);
  out.push_back(0);
  out.push_back(1);
  out.push_back(nal_hdr);
  int zeros = 0;
  for (uint8_t b : rbsp) {
    if (zeros >= 2 && b <= 3) {
      out.push_back(3);
      zeros = 0;
    }
    out.push_back(b);
    if (b == 0)
      ++zeros;
    else
      zeros = 0;
  }
}

// Build a minimal baseline SPS. iMbW/iMbH control resolution (-> resolution
// change -> DPB reallocation on the second SPS).
void build_sps(std::vector<uint8_t>& out, uint32_t sps_id, uint32_t mbw,
               uint32_t mbh, uint32_t num_ref) {
  BitW w;
  w.u(66, 8);            // profile_idc = baseline
  w.u(0, 8);             // constraint flags + reserved
  w.u(30, 8);            // level_idc
  w.ue(sps_id);          // seq_parameter_set_id
  w.ue(0);               // log2_max_frame_num_minus4
  w.ue(0);               // pic_order_cnt_type = 0
  w.ue(0);               // log2_max_pic_order_cnt_lsb_minus4
  w.ue(num_ref);         // max_num_ref_frames
  w.u(0, 1);             // gaps_in_frame_num_value_allowed_flag
  w.ue(mbw ? mbw - 1 : 0); // pic_width_in_mbs_minus1
  w.ue(mbh ? mbh - 1 : 0); // pic_height_in_map_units_minus1
  w.u(1, 1);             // frame_mbs_only_flag
  w.u(0, 1);             // direct_8x8_inference_flag
  w.u(0, 1);             // frame_cropping_flag
  w.u(0, 1);             // vui_parameters_present_flag
  w.align_rbsp_trailing();
  append_annexb(out, 0x67, w.rbsp());  // nal_ref_idc=3, type=7 (SPS)
}

void build_pps(std::vector<uint8_t>& out, uint32_t pps_id, uint32_t sps_id) {
  BitW w;
  w.ue(pps_id);  // pic_parameter_set_id
  w.ue(sps_id);  // seq_parameter_set_id
  w.u(0, 1);     // entropy_coding_mode_flag
  w.u(0, 1);     // bottom_field_pic_order_in_frame_present_flag
  w.ue(0);       // num_slice_groups_minus1
  w.ue(0);       // num_ref_idx_l0_default_active_minus1
  w.ue(0);       // num_ref_idx_l1_default_active_minus1
  w.u(0, 1);     // weighted_pred_flag
  w.u(0, 2);     // weighted_bipred_idc
  w.se(0);       // pic_init_qp_minus26
  w.se(0);       // pic_init_qs_minus26
  w.se(0);       // chroma_qp_index_offset
  w.u(0, 1);     // deblocking_filter_control_present_flag
  w.u(0, 1);     // constrained_intra_pred_flag
  w.u(0, 1);     // redundant_pic_cnt_present_flag
  w.align_rbsp_trailing();
  append_annexb(out, 0x68, w.rbsp());  // type=8 (PPS)
}

// IDR slice header (minimal); no real macroblock data (decoder will EC).
void build_idr_slice(std::vector<uint8_t>& out, uint32_t pps_id,
                     bool long_term_ref) {
  BitW w;
  w.ue(0);        // first_mb_in_slice
  w.ue(7);        // slice_type = I (7)
  w.ue(pps_id);   // pic_parameter_set_id
  w.u(0, 4);      // frame_num (log2_max_frame_num_minus4=0 -> 4 bits)
  w.ue(0);        // idr_pic_id
  w.u(0, 4);      // pic_order_cnt_lsb
  // dec_ref_pic_marking for IDR:
  w.u(0, 1);                      // no_output_of_prior_pics_flag
  w.u(long_term_ref ? 1 : 0, 1);  // long_term_reference_flag
  w.se(0);        // slice_qp_delta
  w.align_rbsp_trailing();
  append_annexb(out, 0x65, w.rbsp());  // nal_ref_idc=3, type=5 (IDR)
}

// P slice with adaptive ref pic marking carrying one MMCO op. The MMCO opcode
// and its operands are fuzz-controlled so the error path (MMCO returns ERR ->
// RemainOneBufferInDpbForEC under EC) is reachable.
void build_p_slice(std::vector<uint8_t>& out, uint32_t pps_id, uint32_t frame_num,
                   uint32_t mmco_type, int32_t diff_pic_num,
                   uint32_t long_pic_num, uint32_t long_idx,
                   uint32_t max_long_idx) {
  BitW w;
  w.ue(0);        // first_mb_in_slice
  w.ue(5);        // slice_type = P (5)
  w.ue(pps_id);   // pic_parameter_set_id
  w.u(frame_num & 0xF, 4);  // frame_num
  w.u(1, 4);      // pic_order_cnt_lsb
  // ref_pic_list_modification (num_ref_idx_override off): num_ref_idx_active
  // override flag:
  w.u(0, 1);      // num_ref_idx_active_override_flag
  w.u(0, 1);      // ref_pic_list_modification_flag_l0
  // dec_ref_pic_marking (non-IDR):
  w.u(1, 1);      // adaptive_ref_pic_marking_mode_flag = 1
  // one memory_management_control_operation then end (0)
  w.ue(mmco_type);
  switch (mmco_type) {
    case 1:  // MMCO_SHORT2UNUSED
      w.ue((uint32_t)(diff_pic_num < 0 ? 0 : diff_pic_num));  // diff_of_pic_nums_minus1
      break;
    case 2:  // MMCO_LONG2UNUSED
      w.ue(long_pic_num);  // long_term_pic_num
      break;
    case 3:  // MMCO_SHORT2LONG
      w.ue((uint32_t)(diff_pic_num < 0 ? 0 : diff_pic_num));  // diff_of_pic_nums_minus1
      w.ue(long_idx);  // long_term_frame_idx
      break;
    case 4:  // MMCO_SET_MAX_LONG
      w.ue(max_long_idx);  // max_long_term_frame_idx_plus1
      break;
    case 5:  // MMCO_RESET
      break;
    case 6:  // MMCO_LONG
      w.ue(long_idx);  // long_term_frame_idx
      break;
    default:
      break;
  }
  w.ue(0);        // mmco end
  w.se(0);        // slice_qp_delta
  w.align_rbsp_trailing();
  append_annexb(out, 0x61, w.rbsp());  // nal_ref_idc=3, type=1 (non-IDR slice)
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Carve control fields from the head of the fuzz input.
  // We still forward the *whole* (data,size) payload as trailing Annex-B so the
  // recorded PoC seed keeps its bytes-to-API meaning after our scaffold.
  uint32_t mbw_a    = 4;
  uint32_t mbw_b    = 8;
  uint32_t mmco_type = 6;   // default MMCO_LONG
  uint32_t long_idx  = 7;   // > implicit iMaxLongTermFrameIdx so MMCO returns ERR
  uint32_t max_long  = 0;
  uint32_t long_pic  = 0;
  int32_t  diff_pn   = 0;
  uint32_t num_ref   = 1;

  if (size >= 8) {
    mbw_a    = (data[0] & 0x1f) + 1;         // 1..32 mbs wide (res A)
    mbw_b    = (data[1] & 0x1f) + 1;         // 1..32 mbs wide (res B) -> res change
    mmco_type = data[2] % 7;                 // 0..6 (covers all MMCO opcodes)
    long_idx = data[3];                      // fuzzer owns this; not clamped to safe
    max_long = data[4];                      // max_long_term_frame_idx_plus1
    long_pic = data[5];
    diff_pn  = (int32_t)(int8_t)data[6];
    num_ref  = (data[7] & 0x07) + 1;         // 1..8 ref frames
  }

  std::vector<uint8_t> stream;
  stream.reserve(size + 256);

  // Scaffold: SPS(A)+PPS+IDR at resolution A, then SPS(B)+PPS+P at resolution B.
  // The second SPS with a different resolution triggers SyncPictureResolutionExt
  // -> DPB reallocation; the P slice's adaptive MMCO op drives the marking path.
  build_sps(stream, /*sps_id*/0, mbw_a, /*mbh*/4, num_ref);
  build_pps(stream, /*pps_id*/0, /*sps_id*/0);
  build_idr_slice(stream, /*pps_id*/0, /*long_term_ref*/ (mmco_type & 1) != 0);

  // second AU: resolution change + P slice with fuzz-controlled MMCO
  build_sps(stream, /*sps_id*/0, mbw_b, /*mbh*/4, num_ref);
  build_pps(stream, /*pps_id*/0, /*sps_id*/0);
  build_p_slice(stream, /*pps_id*/0, /*frame_num*/1, mmco_type, diff_pn,
                long_pic, long_idx, max_long);

  // Append the raw fuzz payload as additional Annex-B bytes so the PoC seed and
  // its mutations continue to drive real NAL parsing after the scaffold.
  if (size) {
    stream.insert(stream.end(), data, data + size);
  }

  // --- Decode (mirrors reference harness setup, EC enabled) -------------------
  int iLevelSetting = (int)WELS_LOG_QUIET;
  ISVCDecoder *pDecoder = nullptr;
  SDecodingParam sDecParam;
  memset(&sDecParam, 0, sizeof(sDecParam));
  sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;  // EC active -> RemainOneBufferInDpbForEC path
  sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;

  if (WelsCreateDecoder(&pDecoder) != 0 || pDecoder == nullptr) {
    return 0;
  }
  if (pDecoder->Initialize(&sDecParam) != 0) {
    WelsDestroyDecoder(pDecoder);
    return 0;
  }
  pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

  SBufferInfo sDstBufInfo;
  memset(&sDstBufInfo, 0, sizeof(sDstBufInfo));
  uint8_t *pData[3] = {nullptr, nullptr, nullptr};

  // Split into NAL-sized chunks like the reference harness and feed NoDelay so
  // CheckAndFinishLastPic / MarkECFrameAsRef / WelsMarkAsRef run per AU boundary.
  const uint8_t *buf = stream.data();
  int32_t total = (int32_t)stream.size();
  int32_t pos = 0;
  while (pos < total) {
    // find next start code after this one
    int32_t next = pos + 3;
    for (; next + 3 <= total; ++next) {
      if (buf[next] == 0 && buf[next + 1] == 0 && buf[next + 2] == 0 &&
          next + 3 < total && buf[next + 3] == 1) {
        break;
      }
      if (buf[next] == 0 && buf[next + 1] == 0 && buf[next + 2] == 1) {
        break;
      }
    }
    if (next + 3 > total) next = total;
    int32_t chunk = next - pos;
    if (chunk <= 0) break;
    pDecoder->DecodeFrameNoDelay(buf + pos, chunk, pData, &sDstBufInfo);
    pos = next;
  }

  // flush
  int32_t eos = 1;
  pDecoder->SetOption(DECODER_OPTION_END_OF_STREAM, (void *)&eos);
  pDecoder->DecodeFrameNoDelay(nullptr, 0, pData, &sDstBufInfo);

  pDecoder->Uninitialize();
  WelsDestroyDecoder(pDecoder);
  return 0;
}