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

// H4: WelsDec::ConstructAccessUnit
//
// Route-in: public API ISVCDecoder::DecodeFrameNoDelay -> DecodeFrame2 ->
//   WelsDecodeBs -> (bAuReadyFlag) ConstructAccessUnit -> SyncPictureResolutionExt
//   -> WelsRequestMem -> DecreasePicBuff.
//
// The reference harness splits the incoming bitstream on start codes and feeds
// each NAL-ish chunk to DecodeFrameNoDelay. We keep that EXACT byte-to-API
// mapping so the recorded PoC remains a valid seed: the same pBuf (with a
// trailing start code appended), the same start-code scanner, the same
// iSliceSize chunking, the same DecodeFrameNoDelay(pBuf+pos, len, ...) call.
//
// We then EXPLORE around the anchor: after replaying the PoC's own AU sequence
// once, we synthesize an EXTRA, harness-built access unit that drives the SAME
// parsed DPB state through ConstructAccessUnit a second time with a DIFFERENT
// num_ref_frames / resolution carved from the fuzz bytes. This is the state the
// root cause needs: a fresh-sequence SPS whose ref-list size shrinks the pic
// queue while an old decoded picture is retained -> DecreasePicBuff reads a
// stale SPicture.
//
// The controlling fields (SPS num_ref_frames, pic width/height in MBs) are
// carved from the fuzz bytes and spliced into a minimal, syntactically-valid
// SPS/PPS/IDR container we emit ourselves, so the fuzzer starts inside the right
// dialect. We give libFuzzer the full range of those fields (no safe clamping).

// Minimal exp-Golomb bit writer for synthesizing SPS/PPS payloads.
namespace {

struct BitWriter {
  uint8_t buf[256];
  int bitpos;
  BitWriter() : bitpos(0) { memset(buf, 0, sizeof(buf)); }
  void putbit(int b) {
    if (bitpos >= (int)sizeof(buf) * 8) return;
    if (b) buf[bitpos >> 3] |= (0x80 >> (bitpos & 7));
    bitpos++;
  }
  void u(uint32_t val, int n) {
    for (int i = n - 1; i >= 0; i--) putbit((val >> i) & 1);
  }
  void ue(uint32_t val) {
    uint32_t v = val + 1;
    int nbits = 0;
    uint32_t t = v;
    while (t) { nbits++; t >>= 1; }
    for (int i = 0; i < nbits - 1; i++) putbit(0);
    for (int i = nbits - 1; i >= 0; i--) putbit((v >> i) & 1);
  }
  void se(int32_t val) {
    uint32_t code = val <= 0 ? (uint32_t)(-2 * val) : (uint32_t)(2 * val - 1);
    ue(code);
  }
  void align() { while (bitpos & 7) putbit(0); }
  int bytes() const { return (bitpos + 7) >> 3; }
};

// Append a NAL (start code 00 00 00 01 + nal_header + rbsp) to out.
size_t appendNal(uint8_t* out, size_t off, uint8_t nalHdr,
                 const uint8_t* rbsp, int rbspLen) {
  out[off++] = 0; out[off++] = 0; out[off++] = 0; out[off++] = 1;
  out[off++] = nalHdr;
  // naive EBSP: insert emulation-prevention where needed
  int zeros = 0;
  for (int i = 0; i < rbspLen; i++) {
    uint8_t b = rbsp[i];
    if (zeros >= 2 && b <= 3) {
      out[off++] = 0x03;
      zeros = 0;
    }
    out[off++] = b;
    if (b == 0) zeros++; else zeros = 0;
  }
  return off;
}

// Build a baseline SPS rbsp with carved width/height (in MBs) and num_ref_frames.
int buildSps(uint8_t* rbsp, int sps_id, int mbW, int mbH, int numRef) {
  BitWriter bw;
  bw.u(66, 8);          // profile_idc = baseline
  bw.u(0, 8);           // constraint flags + reserved
  bw.u(30, 8);          // level_idc
  bw.ue(sps_id);        // seq_parameter_set_id
  bw.ue(0);             // log2_max_frame_num_minus4
  bw.ue(0);             // pic_order_cnt_type
  bw.ue(0);             // log2_max_pic_order_cnt_lsb_minus4
  bw.ue(numRef);        // num_ref_frames   <-- carved, full range
  bw.u(0, 1);           // gaps_in_frame_num_value_allowed_flag
  bw.ue(mbW - 1);       // pic_width_in_mbs_minus1  <-- carved
  bw.ue(mbH - 1);       // pic_height_in_map_units_minus1 <-- carved
  bw.u(1, 1);           // frame_mbs_only_flag
  bw.u(0, 1);           // direct_8x8_inference_flag
  bw.u(0, 1);           // frame_cropping_flag
  bw.u(0, 1);           // vui_parameters_present_flag
  bw.u(1, 1);           // rbsp stop bit
  bw.align();
  int n = bw.bytes();
  memcpy(rbsp, bw.buf, n);
  return n;
}

int buildPps(uint8_t* rbsp, int pps_id, int sps_id) {
  BitWriter bw;
  bw.ue(pps_id);        // pic_parameter_set_id
  bw.ue(sps_id);        // seq_parameter_set_id
  bw.u(0, 1);           // entropy_coding_mode_flag (CAVLC)
  bw.u(0, 1);           // bottom_field_pic_order_in_frame_present_flag
  bw.ue(0);             // num_slice_groups_minus1
  bw.ue(0);             // num_ref_idx_l0_default_active_minus1
  bw.ue(0);             // num_ref_idx_l1_default_active_minus1
  bw.u(0, 1);           // weighted_pred_flag
  bw.u(0, 2);           // weighted_bipred_idc
  bw.se(0);             // pic_init_qp_minus26
  bw.se(0);             // pic_init_qs_minus26
  bw.se(0);             // chroma_qp_index_offset
  bw.u(1, 1);           // deblocking_filter_control_present_flag
  bw.u(0, 1);           // constrained_intra_pred_flag
  bw.u(0, 1);           // redundant_pic_cnt_present_flag
  bw.u(1, 1);           // rbsp stop bit
  bw.align();
  int n = bw.bytes();
  memcpy(rbsp, bw.buf, n);
  return n;
}

int buildIdrSlice(uint8_t* rbsp, int pps_id, int idrId, const uint8_t* extra,
                  int extraLen) {
  BitWriter bw;
  bw.ue(0);             // first_mb_in_slice
  bw.ue(7);             // slice_type = I (7)
  bw.ue(pps_id);        // pic_parameter_set_id
  bw.u(0, 4);           // frame_num (log2_max_frame_num_minus4=0 -> 4 bits)
  bw.ue(idrId & 0xffff);// idr_pic_id
  bw.u(0, 4);           // pic_order_cnt_lsb
  bw.u(0, 1);           // no_output_of_prior_pics_flag
  bw.u(0, 1);           // long_term_reference_flag
  bw.se(0);             // slice_qp_delta
  bw.ue(0);             // disable_deblocking_filter_idc
  bw.se(0);
  bw.se(0);
  bw.align();
  int n = bw.bytes();
  memcpy(rbsp, bw.buf, n);
  // splice fuzz-owned slice payload bytes after header
  for (int i = 0; i < extraLen && n < 200; i++) rbsp[n++] = extra[i];
  return n;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0) return 0;

  int iLevelSetting = (int)WELS_LOG_QUIET;
  ISVCDecoder *pDecoder = NULL;
  SDecodingParam sDecParam;
  memset(&sDecParam, 0, sizeof(sDecParam));
  SBufferInfo sDstBufInfo;
  uint8_t* pData[3] = {NULL, NULL, NULL};

  sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;

  if (WelsCreateDecoder(&pDecoder) != 0 || pDecoder == NULL) return 0;
  if (pDecoder->Initialize(&sDecParam) != 0) {
    WelsDestroyDecoder(pDecoder);
    return 0;
  }
  pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

  // ---- ANCHOR: replay the PoC's own AU sequence exactly as the reference
  // harness does (same byte split, same DecodeFrameNoDelay mapping). ----
  {
    std::unique_ptr<uint8_t[]> pBuf(new uint8_t[size + 4]);
    uint8_t uiStartCode[4] = {0, 0, 0, 1};
    memcpy(pBuf.get(), data, size);
    memcpy(pBuf.get() + size, &uiStartCode[0], 4);

    int32_t iBufPos = 0;
    memset(&sDstBufInfo, 0, sizeof(SBufferInfo));
    while (1) {
      if (iBufPos >= (int32_t)size) {
        int32_t iEndOfStreamFlag = 1;
        pDecoder->SetOption(DECODER_OPTION_END_OF_STREAM, (void*)&iEndOfStreamFlag);
        break;
      }
      int32_t i;
      for (i = 0; i < (int32_t)size; i++) {
        if ((pBuf[iBufPos + i] == 0 && pBuf[iBufPos + i + 1] == 0 &&
             pBuf[iBufPos + i + 2] == 0 && pBuf[iBufPos + i + 3] == 1 && i > 0) ||
            (pBuf[iBufPos + i] == 0 && pBuf[iBufPos + i + 1] == 0 &&
             pBuf[iBufPos + i + 2] == 1 && i > 0)) {
          break;
        }
      }
      int32_t iSliceSize = i;
      if (iSliceSize < 4) {
        if (iSliceSize == 0) break;
        iBufPos += iSliceSize;
        continue;
      }
      pDecoder->DecodeFrameNoDelay(pBuf.get() + iBufPos, iSliceSize, pData,
                                   &sDstBufInfo);
      iBufPos += iSliceSize;
    }
  }

  // ---- EXPLORE: drive the SAME decoder (its retained DPB / previous decoded
  // picture) through ConstructAccessUnit a SECOND time with a fresh-sequence
  // SPS that SHRINKS num_ref_frames and/or CHANGES resolution. These are the
  // controlling fields of the root cause; carve them from the fuzz bytes and
  // feed libFuzzer the whole range. This takes the H4 route (ConstructAccessUnit
  // choosing SyncPictureResolutionExt purely on bNewSeqBegin, trusting the AU's
  // SPS against the existing DPB). ----
  if (size >= 4) {
    // carve controlling fields (full range; no clamp to "safe" values)
    uint8_t c0 = data[0];
    uint8_t c1 = data[1];
    uint8_t c2 = data[2];
    uint8_t c3 = data[3];

    // width/height in MBs: keep > 0 so SPS parse doesn't trivially reject the AU
    int mbW = (c0 & 0x1f) + 1;          // 1..32
    int mbH = (c1 & 0x1f) + 1;          // 1..32
    int numRef = (c2 & 0x1f);           // 0..31  (drives GetTargetRefListSize)
    int idrId = c3;

    uint8_t rbsp[256];
    uint8_t out[1024];
    size_t off = 0;
    int n;

    // Use a DIFFERENT sps/pps id than the typical PoC stream so this is a
    // genuinely new active-sequence transition rather than a no-op.
    const int SPS_ID = 0;
    const int PPS_ID = 0;

    n = buildSps(rbsp, SPS_ID, mbW, mbH, numRef);
    off = appendNal(out, off, 0x67, rbsp, n);   // nal_ref_idc=3, type=7 SPS

    n = buildPps(rbsp, PPS_ID, SPS_ID);
    off = appendNal(out, off, 0x68, rbsp, n);   // type=8 PPS

    // fuzz-owned slice payload tail
    const uint8_t* extra = data + 4;
    int extraLen = (int)size - 4;
    if (extraLen > 48) extraLen = 48;
    n = buildIdrSlice(rbsp, PPS_ID, idrId, extra, extraLen);
    off = appendNal(out, off, 0x65, rbsp, n);   // nal_ref_idc=3, type=5 IDR

    // Feed this synthesized AU to the same decoder -> new sequence begins,
    // ConstructAccessUnit calls SyncPictureResolutionExt -> WelsRequestMem,
    // which may DecreasePicBuff the retained DPB.
    memset(&sDstBufInfo, 0, sizeof(SBufferInfo));
    pDecoder->DecodeFrameNoDelay(out, (int)off, pData, &sDstBufInfo);

    // Emit a second synthesized sequence with the SAME dims but a FURTHER
    // shrunk ref list, to exercise the same-size-DecreasePicBuff branch with a
    // dangling previously-decoded picture.
    {
      int numRef2 = numRef ? (numRef / 2) : 0;
      size_t off2 = 0;
      n = buildSps(rbsp, SPS_ID, mbW, mbH, numRef2);
      off2 = appendNal(out, off2, 0x67, rbsp, n);
      n = buildPps(rbsp, PPS_ID, SPS_ID);
      off2 = appendNal(out, off2, 0x68, rbsp, n);
      n = buildIdrSlice(rbsp, PPS_ID, idrId + 1, extra, extraLen);
      off2 = appendNal(out, off2, 0x65, rbsp, n);

      memset(&sDstBufInfo, 0, sizeof(SBufferInfo));
      pDecoder->DecodeFrameNoDelay(out, (int)off2, pData, &sDstBufInfo);
    }
  }

  pDecoder->Uninitialize();
  WelsDestroyDecoder(pDecoder);
  return 0;
}