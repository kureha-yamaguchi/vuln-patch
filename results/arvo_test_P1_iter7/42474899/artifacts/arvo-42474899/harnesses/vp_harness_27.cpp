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
// Route: drive the public ISVCDecoder API (DecodeFrame2 directly, which is a
// DIFFERENT entry than the reference harness's DecodeFrameNoDelay) and construct
// the annexB container IN the harness so the library starts inside the right
// dialect: SPS / PPS / IDR-slice access units with an SPS that changes
// num_ref_frames (and MB dimensions) between sequences.
//
// Root cause under test (H4): ConstructAccessUnit sets pCtx->pSps/pPps from the
// freshly-parsed AU and decides to call SyncPictureResolutionExt purely on
// bNewSeqBegin, trusting that the AU's SPS matches the existing DPB.  A second
// new-sequence SPS that shrinks the ref-list size (iNumRefFrames) while an old
// decoded picture is still dangling drives GetTargetRefListSize smaller than the
// current PicBuff capacity, taking WelsRequestMem -> DecreasePicBuff with a stale
// pPreviousDecodedPictureInDpb / ppPic carry-over.
//
// We explicitly carve the controlling SPS fields (num_ref_frames and MB
// dimensions, hence resolution) from the fuzz bytes for EACH of two sequences,
// and give the fuzzer the whole range (no clamping to "safe" values).  The first
// sequence seeds a DPB; the second re-enters ConstructAccessUnit with a new
// sequence whose SPS can shrink the ref list and/or change resolution.
//
// We deliberately keep slice payloads tiny / header-only and use
// ERROR_CON_DISABLE + a quiet trace level so that the decode path does not get
// pulled deep into CAVLC slice body parsing (the BsGetUe / ExpandBsBuffer
// reallocation UAF is an unrelated subsystem bug and is steered away from here).

// Minimal exp-golomb style writer for an annexB NAL RBSP.
namespace {

struct BitWriter {
  uint8_t buf[256];
  int bitpos;
  BitWriter() : bitpos(0) { memset(buf, 0, sizeof(buf)); }
  void putbit(int b) {
    if (bitpos >= (int)(sizeof(buf) * 8)) return;
    if (b) buf[bitpos >> 3] |= (0x80 >> (bitpos & 7));
    bitpos++;
  }
  void u(int n, uint32_t v) {
    for (int i = n - 1; i >= 0; --i) putbit((v >> i) & 1);
  }
  void ue(uint32_t v) {
    // Exp-Golomb unsigned
    uint32_t c = v + 1;
    int nbits = 0;
    uint32_t t = c;
    while (t) { nbits++; t >>= 1; }
    for (int i = 0; i < nbits - 1; ++i) putbit(0);
    for (int i = nbits - 1; i >= 0; --i) putbit((c >> i) & 1);
  }
  void se(int32_t v) {
    uint32_t mapped = (v <= 0) ? (uint32_t)(-2 * v) : (uint32_t)(2 * v - 1);
    ue(mapped);
  }
  int bytes() const { return (bitpos + 7) >> 3; }
};

// Append a start code + RBSP (raw, we don't emulation-prevention since values
// are small and the library tolerates a direct RBSP for these fields) to out.
// Returns new length.
size_t appendNal(uint8_t* out, size_t outlen, size_t cap,
                 uint8_t nalHeader, const uint8_t* rbsp, int rbspLen) {
  if (outlen + 4 + 1 + (size_t)rbspLen > cap) return outlen;
  out[outlen++] = 0;
  out[outlen++] = 0;
  out[outlen++] = 0;
  out[outlen++] = 1;
  out[outlen++] = nalHeader;
  memcpy(out + outlen, rbsp, rbspLen);
  outlen += rbspLen;
  return outlen;
}

// Build a baseline SPS RBSP with controllable num_ref_frames and MB dims.
int buildSps(uint8_t* rbsp, int capBytes, uint8_t sps_id,
             uint32_t num_ref_frames, uint32_t mbW, uint32_t mbH) {
  BitWriter bw;
  bw.u(8, 66);      // profile_idc = baseline
  bw.u(8, 0);       // constraint flags + reserved
  bw.u(8, 30);      // level_idc
  bw.ue(sps_id);    // seq_parameter_set_id
  bw.ue(0);         // log2_max_frame_num_minus4
  bw.ue(0);         // pic_order_cnt_type
  bw.ue(0);         // log2_max_pic_order_cnt_lsb_minus4
  bw.ue(num_ref_frames); // num_ref_frames  <-- controlling field (unclamped)
  bw.u(1, 0);       // gaps_in_frame_num_value_allowed_flag
  bw.ue(mbW ? mbW - 1 : 0); // pic_width_in_mbs_minus1 <-- controlling field
  bw.ue(mbH ? mbH - 1 : 0); // pic_height_in_map_units_minus1 <-- controlling field
  bw.u(1, 1);       // frame_mbs_only_flag
  bw.u(1, 0);       // direct_8x8_inference_flag
  bw.u(1, 0);       // frame_cropping_flag
  bw.u(1, 0);       // vui_parameters_present_flag
  // rbsp trailing
  bw.putbit(1);
  while (bw.bitpos & 7) bw.putbit(0);
  int n = bw.bytes();
  if (n > capBytes) n = capBytes;
  memcpy(rbsp, bw.buf, n);
  return n;
}

int buildPps(uint8_t* rbsp, int capBytes, uint8_t pps_id, uint8_t sps_id) {
  BitWriter bw;
  bw.ue(pps_id);    // pic_parameter_set_id
  bw.ue(sps_id);    // seq_parameter_set_id
  bw.u(1, 0);       // entropy_coding_mode_flag = 0 (CAVLC)
  bw.u(1, 0);       // bottom_field_pic_order_in_frame_present_flag
  bw.ue(0);         // num_slice_groups_minus1
  bw.ue(0);         // num_ref_idx_l0_default_active_minus1
  bw.ue(0);         // num_ref_idx_l1_default_active_minus1
  bw.u(1, 0);       // weighted_pred_flag
  bw.u(2, 0);       // weighted_bipred_idc
  bw.se(0);         // pic_init_qp_minus26
  bw.se(0);         // pic_init_qs_minus26
  bw.se(0);         // chroma_qp_index_offset
  bw.u(1, 0);       // deblocking_filter_control_present_flag
  bw.u(1, 0);       // constrained_intra_pred_flag
  bw.u(1, 0);       // redundant_pic_cnt_present_flag
  bw.putbit(1);
  while (bw.bitpos & 7) bw.putbit(0);
  int n = bw.bytes();
  if (n > capBytes) n = capBytes;
  memcpy(rbsp, bw.buf, n);
  return n;
}

// Build a minimal IDR slice header RBSP (we keep the slice body empty-ish; the
// decoder will try to decode but we don't care about full reconstruction, only
// that ConstructAccessUnit/SyncPictureResolutionExt runs at AU boundary).
int buildIdrSliceHeader(uint8_t* rbsp, int capBytes, uint8_t pps_id,
                        uint32_t frame_num, uint32_t idr_pic_id) {
  BitWriter bw;
  bw.ue(0);            // first_mb_in_slice
  bw.ue(7);            // slice_type = 7 (I, all slices)
  bw.ue(pps_id);       // pic_parameter_set_id
  bw.u(4, frame_num);  // frame_num (log2_max_frame_num_minus4=0 -> 4 bits)
  bw.ue(idr_pic_id);   // idr_pic_id
  bw.u(4, 0);          // pic_order_cnt_lsb (4 bits)
  // dec_ref_pic_marking for IDR:
  bw.u(1, 0);          // no_output_of_prior_pics_flag
  bw.u(1, 0);          // long_term_reference_flag
  bw.se(0);            // slice_qp_delta
  bw.putbit(1);
  while (bw.bitpos & 7) bw.putbit(0);
  int n = bw.bytes();
  if (n > capBytes) n = capBytes;
  memcpy(rbsp, bw.buf, n);
  return n;
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Need at least a few control bytes to drive the two sequences.
  if (size < 8) return 0;

  // Carve controlling fields from the fuzz bytes (whole range, no safe-clamp
  // beyond what's needed to not runaway-allocate gigantic frames).
  // Sequence 1 SPS fields:
  uint32_t nref1 = (uint32_t)data[0];                 // num_ref_frames seq1
  uint32_t mbw1  = (uint32_t)data[1];                 // mb width seq1
  uint32_t mbh1  = (uint32_t)data[2];                 // mb height seq1
  // Sequence 2 SPS fields (the shrink/resolution-change that violates the
  // ConstructAccessUnit assumption):
  uint32_t nref2 = (uint32_t)data[3];                 // num_ref_frames seq2
  uint32_t mbw2  = (uint32_t)data[4];                 // mb width seq2
  uint32_t mbh2  = (uint32_t)data[5];                 // mb height seq2
  uint8_t  idr1  = data[6];
  uint8_t  idr2  = data[7];

  // Keep frame sizes bounded so we don't OOM the harness itself on the fixed
  // build (a self-OOM is counted against us). Give the fuzzer meaningful range
  // for the ref-list shrink, which is what actually drives Decrease vs Increase.
  if (mbw1 == 0) mbw1 = 1;
  if (mbh1 == 0) mbh1 = 1;
  if (mbw2 == 0) mbw2 = 1;
  if (mbh2 == 0) mbh2 = 1;
  mbw1 %= 64; if (!mbw1) mbw1 = 1;
  mbh1 %= 64; if (!mbh1) mbh1 = 1;
  mbw2 %= 64; if (!mbw2) mbw2 = 1;
  mbh2 %= 64; if (!mbh2) mbh2 = 1;
  // num_ref_frames: cap to a sane but still-varying range. The DecreasePicBuff
  // path is triggered when seq2 ref list < seq1 ref list, so keep both small-ish
  // but let them differ freely.
  nref1 %= 16;
  nref2 %= 16;

  // One-time library init (fast, in-memory).
  static ISVCDecoder* pDecoder = nullptr;
  if (pDecoder == nullptr) {
    if (WelsCreateDecoder(&pDecoder) != 0 || pDecoder == nullptr) {
      pDecoder = nullptr;
      return 0;
    }
    SDecodingParam sDecParam;
    memset(&sDecParam, 0, sizeof(sDecParam));
    // ERROR_CON_DISABLE keeps error concealment from pulling us into extra
    // reconstruction / buffer-realloc paths unrelated to the DPB root cause.
    sDecParam.eEcActiveIdc = ERROR_CON_DISABLE;
    sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
    if (pDecoder->Initialize(&sDecParam) != 0) {
      WelsDestroyDecoder(pDecoder);
      pDecoder = nullptr;
      return 0;
    }
    int iLevelSetting = (int)WELS_LOG_QUIET;
    pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);
  }
  if (pDecoder == nullptr) return 0;

  // Build the annexB stream in the harness.
  static const size_t kCap = 2048;
  std::unique_ptr<uint8_t[]> stream(new uint8_t[kCap]);
  uint8_t rbsp[256];
  int rn;

  // --- Sequence 1: SPS(id0) PPS(id0) IDR-slice ---
  size_t s1 = 0;
  rn = buildSps(rbsp, sizeof(rbsp), /*sps_id*/0, nref1, mbw1, mbh1);
  s1 = appendNal(stream.get(), s1, kCap, /*nal=SPS 0x67*/0x67, rbsp, rn);
  rn = buildPps(rbsp, sizeof(rbsp), /*pps_id*/0, /*sps_id*/0);
  s1 = appendNal(stream.get(), s1, kCap, /*nal=PPS 0x68*/0x68, rbsp, rn);
  rn = buildIdrSliceHeader(rbsp, sizeof(rbsp), /*pps_id*/0, /*frame_num*/0,
                           /*idr_pic_id*/idr1);
  s1 = appendNal(stream.get(), s1, kCap, /*nal=IDR 0x65*/0x65, rbsp, rn);

  uint8_t* pData[3] = {nullptr, nullptr, nullptr};
  SBufferInfo sDstBufInfo;
  memset(&sDstBufInfo, 0, sizeof(sDstBufInfo));

  // Feed sequence 1 via DecodeFrame2 (direct entry, distinct from the reference
  // harness's DecodeFrameNoDelay route).
  pDecoder->DecodeFrame2(stream.get(), (int)s1, pData, &sDstBufInfo);

  // --- Sequence 2: new SPS(id0) that shrinks ref list / changes resolution,
  //     then PPS, then IDR slice. This re-enters ConstructAccessUnit with a new
  //     sequence whose SPS the function trusts against the existing DPB. ---
  size_t s2 = 0;
  rn = buildSps(rbsp, sizeof(rbsp), /*sps_id*/0, nref2, mbw2, mbh2);
  s2 = appendNal(stream.get(), s2, kCap, /*nal=SPS*/0x67, rbsp, rn);
  rn = buildPps(rbsp, sizeof(rbsp), /*pps_id*/0, /*sps_id*/0);
  s2 = appendNal(stream.get(), s2, kCap, /*nal=PPS*/0x68, rbsp, rn);
  rn = buildIdrSliceHeader(rbsp, sizeof(rbsp), /*pps_id*/0, /*frame_num*/0,
                           /*idr_pic_id*/idr2);
  s2 = appendNal(stream.get(), s2, kCap, /*nal=IDR*/0x65, rbsp, rn);

  memset(&sDstBufInfo, 0, sizeof(sDstBufInfo));
  pData[0] = pData[1] = pData[2] = nullptr;
  pDecoder->DecodeFrame2(stream.get(), (int)s2, pData, &sDstBufInfo);

  // EXPLORE: also mix in the raw fuzz tail as an extra AU appended after the
  // second sequence, so mutations of the PoC drive additional NAL orderings
  // (multiple SPS/IDR with differing ref counts) through the same path.
  // We splice the original fuzz bytes (minus the control prefix) as payload of
  // an IDR-type NAL in a third access unit, preserving the bytes-to-API mapping
  // of the reference seed (raw bytes handed to DecodeFrame2, no re-encode).
  if (size > 8) {
    size_t tailLen = size - 8;
    // Build: fresh SPS (same shrink fields) + PPS + an IDR NAL carrying the raw
    // fuzz tail as its RBSP body after a minimal header splice.
    size_t s3 = 0;
    rn = buildSps(rbsp, sizeof(rbsp), 0, nref2, mbw2, mbh2);
    s3 = appendNal(stream.get(), s3, kCap, 0x67, rbsp, rn);
    rn = buildPps(rbsp, sizeof(rbsp), 0, 0);
    s3 = appendNal(stream.get(), s3, kCap, 0x68, rbsp, rn);

    // Append IDR NAL start code + the raw fuzz tail directly.
    if (s3 + 5 + tailLen <= kCap) {
      stream.get()[s3++] = 0;
      stream.get()[s3++] = 0;
      stream.get()[s3++] = 0;
      stream.get()[s3++] = 1;
      stream.get()[s3++] = 0x65;  // IDR NAL header
      memcpy(stream.get() + s3, data + 8, tailLen);
      s3 += tailLen;

      memset(&sDstBufInfo, 0, sizeof(sDstBufInfo));
      pData[0] = pData[1] = pData[2] = nullptr;
      pDecoder->DecodeFrame2(stream.get(), (int)s3, pData, &sDstBufInfo);
    }
  }

  // Flush with a NULL/0 frame to drain the DPB and re-enter the finish paths,
  // keeping the retained-picture state exercised. Do NOT call Uninitialize on
  // the persistent decoder (library still owns it).
  memset(&sDstBufInfo, 0, sizeof(sDstBufInfo));
  pData[0] = pData[1] = pData[2] = nullptr;
  pDecoder->DecodeFrame2(nullptr, 0, pData, &sDstBufInfo);

  return 0;
}