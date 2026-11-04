// H1 sibling harness: drive WelsDec::WelsDelShortFromListSetUnref via MMCO_SHORT2UNUSED.
//
// Route: build an Annex-B stream in-harness that
//   (1) establishes resolution A via an SPS+PPS+IDR (allocates pic buffers),
//   (2) changes resolution via a second SPS (forces SyncPictureResolutionExt ->
//       WelsRequestMem -> DestroyPicBuff -> FreePicture, leaving stale short-ref ptrs),
//   (3) feeds a non-IDR P-slice carrying dec_ref_pic_marking with
//       adaptive_ref_pic_marking_mode_flag=1 and an MMCO_SHORT2UNUSED (type=1)
//       op list, so WelsMarkAsRef->MMCO->MMCOProcess takes the SHORT2UNUSED branch
//       -> WelsDelShortFromListSetUnref -> SetUnRef on a possibly-freed short ref.
//
// The anchored main input (data,size) is still fed byte-for-byte through
// DecodeFrameNoDelay the same way the reference harness does, so the recorded PoC
// remains a valid seed. We ALSO drive the fuzzer-controlled SPS dimensions and
// MMCO fields through the extra synthesized stream, opening a route the EC-only
// reference harness and prior siblings do not take.
//
// New project entry/route differentiator: this harness exercises DecodeFrameNoDelay
// with a self-built short-term-ref MMCO container AND calls SetOption with
// DECODER_OPTION_ERROR_CON_IDC to flip EC mode from the fuzz bytes — a configuration
// path the accepted set's fixed ERROR_CON_SLICE_COPY harness does not drive.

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

// Minimal exp-Golomb / bit writer for synthesizing H.264 RBSP.
struct BitWriter {
  std::vector<uint8_t> bytes;
  int bitpos = 0; // bits used in current last byte (0..7)

  void putBit(int b) {
    if (bitpos == 0) bytes.push_back(0);
    if (b) bytes.back() |= (uint8_t)(1 << (7 - bitpos));
    bitpos = (bitpos + 1) & 7;
  }
  void putBits(uint32_t v, int n) {
    for (int i = n - 1; i >= 0; --i) putBit((v >> i) & 1);
  }
  void ue(uint32_t v) {
    uint32_t x = v + 1;
    int nbits = 0;
    uint32_t t = x;
    while (t) { nbits++; t >>= 1; }
    for (int i = 0; i < nbits - 1; ++i) putBit(0);
    for (int i = nbits - 1; i >= 0; --i) putBit((x >> i) & 1);
  }
  void se(int32_t v) {
    uint32_t mapped = (v <= 0) ? (uint32_t)(-2 * v) : (uint32_t)(2 * v - 1);
    ue(mapped);
  }
  void rbspTrailing() {
    putBit(1);
    while (bitpos != 0) putBit(0);
  }
};

// Emit a NAL into an Annex-B stream with start code and emulation-prevention.
void appendNal(std::vector<uint8_t>& out, uint8_t nalHeader,
               const std::vector<uint8_t>& rbsp) {
  out.push_back(0);
  out.push_back(0);
  out.push_back(0);
  out.push_back(1);
  out.push_back(nalHeader);
  int zeros = 0;
  for (size_t i = 0; i < rbsp.size(); ++i) {
    uint8_t b = rbsp[i];
    if (zeros >= 2 && b <= 0x03) {
      out.push_back(0x03);
      zeros = 0;
    }
    out.push_back(b);
    if (b == 0) zeros++;
    else zeros = 0;
  }
}

// Build a baseline SPS RBSP with controllable dimensions (in MBs).
std::vector<uint8_t> buildSps(uint8_t spsId, uint32_t mbW, uint32_t mbH,
                              uint32_t numRefFrames, uint32_t log2MaxFrameNum) {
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
  bw.rbspTrailing();
  return bw.bytes;
}

std::vector<uint8_t> buildPps(uint8_t ppsId, uint8_t spsId) {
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
  bw.rbspTrailing();
  return bw.bytes;
}

// Build an IDR slice RBSP (I slice, first_mb=0).
std::vector<uint8_t> buildIdrSlice(uint8_t ppsId, uint32_t log2MaxFrameNum,
                                   uint32_t idrPicId) {
  BitWriter bw;
  bw.ue(0);                   // first_mb_in_slice
  bw.ue(7);                   // slice_type = I (7 -> I all)
  bw.ue(ppsId);               // pic_parameter_set_id
  bw.putBits(0, log2MaxFrameNum); // frame_num = 0
  bw.ue(idrPicId);            // idr_pic_id
  bw.putBits(0, 4 + 4);       // pic_order_cnt_lsb (log2max=8)
  // dec_ref_pic_marking for IDR: no_output_of_prior_pics, long_term_reference
  bw.putBit(0);               // no_output_of_prior_pics_flag
  bw.putBit(0);               // long_term_reference_flag
  bw.se(0);                   // slice_qp_delta
  bw.rbspTrailing();
  return bw.bytes;
}

// Build a non-IDR P slice carrying adaptive MMCO with SHORT2UNUSED.
std::vector<uint8_t> buildPSliceMmcoShort2Unused(uint8_t ppsId,
                                                 uint32_t log2MaxFrameNum,
                                                 uint32_t frameNum,
                                                 int32_t diffOfPicNum) {
  BitWriter bw;
  bw.ue(0);                        // first_mb_in_slice
  bw.ue(5);                        // slice_type = P (5 -> P all)
  bw.ue(ppsId);                    // pic_parameter_set_id
  bw.putBits(frameNum, log2MaxFrameNum); // frame_num
  bw.putBits(0, 4 + 4);            // pic_order_cnt_lsb
  // num_ref_idx_active_override_flag
  bw.putBit(0);
  // ref_pic_list_modification: ref_pic_list_modification_flag_l0
  bw.putBit(0);
  // dec_ref_pic_marking (non-IDR):
  bw.putBit(1);                    // adaptive_ref_pic_marking_mode_flag = 1
  // one MMCO op: memory_management_control_operation = 1 (SHORT2UNUSED)
  bw.ue(1);
  // difference_of_pic_nums_minus1
  int32_t d = diffOfPicNum;
  if (d < 0) d = 0;
  bw.ue((uint32_t)d);              // difference_of_pic_nums_minus1
  // MMCO_END
  bw.ue(0);
  bw.se(0);                        // slice_qp_delta
  bw.rbspTrailing();
  return bw.bytes;
}

ISVCDecoder* g_decoder = nullptr;

void ensureDecoder() {
  if (g_decoder) return;
  SDecodingParam sDecParam;
  memset(&sDecParam, 0, sizeof(sDecParam));
  sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
  WelsCreateDecoder(&g_decoder);
  if (g_decoder) {
    g_decoder->Initialize(&sDecParam);
    int lvl = (int)WELS_LOG_QUIET;
    g_decoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &lvl);
  }
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  ensureDecoder();
  if (!g_decoder) return 0;

  uint8_t* pData[3] = {nullptr, nullptr, nullptr};
  SBufferInfo sDstBufInfo;

  // ---- Carve fuzzer-controlled fields for the synthesized short-ref MMCO stream.
  // Give libFuzzer the full range of the controlling fields: SPS dimensions that
  // force a resolution change (SyncPictureResolutionExt reallocation) and the MMCO
  // diff_of_pic_nums that selects which short-term ref gets handed to SetUnRef.
  uint32_t mbW_A = 4, mbH_A = 4;
  uint32_t mbW_B = 8, mbH_B = 8;
  uint32_t numRef = 2;
  int32_t  diffPic = 0;
  int ecMode = (int)ERROR_CON_SLICE_COPY;

  if (size >= 8) {
    mbW_A = 1 + (data[0] % 16);
    mbH_A = 1 + (data[1] % 16);
    mbW_B = 1 + (data[2] % 16);
    mbH_B = 1 + (data[3] % 16);
    numRef = (data[4] % 8);          // includes 0 (triggers ref-num logic)
    diffPic = (int32_t)(data[5]);    // short-ref selector, unclamped range
    switch (data[6] % 4) {
      case 0: ecMode = (int)ERROR_CON_DISABLE; break;
      case 1: ecMode = (int)ERROR_CON_SLICE_COPY; break;
      case 2: ecMode = (int)ERROR_CON_FRAME_COPY; break;
      default: ecMode = (int)ERROR_CON_SLICE_MV_COPY; break;
    }
  }

  const uint32_t log2MaxFrameNum = 8; // matches 4+4 we used in slice headers

  // Flip EC mode from the fuzz bytes — a configuration route the accepted
  // fixed-ERROR_CON harness does not exercise.
  g_decoder->SetOption(DECODER_OPTION_ERROR_CON_IDC, &ecMode);

  // ---- Build the synthesized Annex-B container that drives the SHORT2UNUSED path.
  std::vector<uint8_t> stream;
  // (1) SPS A + PPS + IDR at resolution A.
  appendNal(stream, 0x67, buildSps(0, mbW_A, mbH_A, numRef, log2MaxFrameNum)); // SPS (nal_ref_idc=3,type=7)
  appendNal(stream, 0x68, buildPps(0, 0));                                     // PPS (type=8)
  appendNal(stream, 0x65, buildIdrSlice(0, log2MaxFrameNum, 0));               // IDR slice (type=5)
  // (2) Resolution-changing SPS B (same sps_id to force reactivation/realloc).
  appendNal(stream, 0x67, buildSps(0, mbW_B, mbH_B, numRef, log2MaxFrameNum));
  appendNal(stream, 0x68, buildPps(0, 0));
  // (3) Non-IDR P slice with adaptive MMCO SHORT2UNUSED.
  appendNal(stream, 0x61, buildPSliceMmcoShort2Unused(0, log2MaxFrameNum, 1, diffPic)); // P slice, nal_ref_idc=3,type=1

  // Feed the synthesized stream NAL-by-NAL (same bytes->API mapping style).
  {
    const uint8_t* buf = stream.data();
    int32_t total = (int32_t)stream.size();
    int32_t pos = 0;
    while (pos < total) {
      // find next start code after current one
      int32_t next = pos + 3;
      while (next + 3 < total) {
        if (buf[next] == 0 && buf[next + 1] == 0 &&
            ((buf[next + 2] == 1) ||
             (buf[next + 2] == 0 && next + 3 < total && buf[next + 3] == 1))) {
          break;
        }
        next++;
      }
      if (next + 3 >= total) next = total;
      int32_t nalLen = next - pos;
      if (nalLen <= 0) break;
      memset(&sDstBufInfo, 0, sizeof(sDstBufInfo));
      g_decoder->DecodeFrameNoDelay(buf + pos, nalLen, pData, &sDstBufInfo);
      pos = next;
    }
  }

  // ---- Anchor: feed the raw fuzz input (the recorded PoC seed) unchanged,
  // the same way the reference harness does, driving the same decoder state.
  if (size > 0) {
    std::unique_ptr<uint8_t[]> pBuf(new uint8_t[size + 4]);
    uint8_t startCode[4] = {0, 0, 0, 1};
    memcpy(pBuf.get(), data, size);
    memcpy(pBuf.get() + size, startCode, 4);

    int32_t iBufPos = 0;
    const int32_t isize = (int32_t)size;
    while (iBufPos < isize) {
      int32_t i;
      for (i = 0; i < isize - iBufPos; i++) {
        if (((pBuf[iBufPos + i] == 0 && pBuf[iBufPos + i + 1] == 0 &&
              pBuf[iBufPos + i + 2] == 0 && pBuf[iBufPos + i + 3] == 1) && i > 0) ||
            ((pBuf[iBufPos + i] == 0 && pBuf[iBufPos + i + 1] == 0 &&
              pBuf[iBufPos + i + 2] == 1) && i > 0)) {
          break;
        }
      }
      int32_t iSliceSize = i;
      if (iSliceSize < 4) {
        if (iSliceSize == 0) break;
        iBufPos += iSliceSize;
        continue;
      }
      memset(&sDstBufInfo, 0, sizeof(sDstBufInfo));
      g_decoder->DecodeFrameNoDelay(pBuf.get() + iBufPos, iSliceSize, pData, &sDstBufInfo);
      iBufPos += iSliceSize;
    }

    int32_t eos = 1;
    g_decoder->SetOption(DECODER_OPTION_END_OF_STREAM, (void*)&eos);
    memset(&sDstBufInfo, 0, sizeof(sDstBufInfo));
    g_decoder->DecodeFrameNoDelay(nullptr, 0, pData, &sDstBufInfo);
  }

  return 0;
}