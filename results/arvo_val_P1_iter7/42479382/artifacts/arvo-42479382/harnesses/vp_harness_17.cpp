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

// Append a NAL unit (with 4-byte start code) to a byte vector.
static void emitNal(std::vector<uint8_t>& out, const uint8_t* payload, size_t len) {
  out.push_back(0); out.push_back(0); out.push_back(0); out.push_back(1);
  for (size_t i = 0; i < len; i++) out.push_back(payload[i]);
}

// Build a minimal SPS NAL payload for a baseline profile with the given
// width/height carved from fuzz bytes. We emit a hand-assembled RBSP.
// We keep the bit layout fixed except for the width/height fields which the
// fuzzer controls, so the decoder enters SyncPictureResolutionExt with a
// resolution it does not already have cached.
//
// Rather than hand-roll exp-golomb bit packing (error prone), we provide a
// couple of fixed known-good SPS/PPS templates for two resolutions and let
// the fuzzer choose which one and in what order, and splice fuzz bytes into
// the trailing portion of slice NALs (which drives reference marking /
// MMCO parsing). The key metamorphic goal: force a resolution change between
// two coded frames, then an IDR / RESET that walks the (now stale) ref list.

// SPS for 16x16 (1 MB), baseline, seq_parameter_set_id=0
static const uint8_t kSpsA[] = {
  0x67, 0x42, 0x00, 0x0a, 0xf8, 0x41, 0xa2
};
// SPS for 32x32 (different resolution), baseline, seq_parameter_set_id=0
static const uint8_t kSpsB[] = {
  0x67, 0x42, 0x00, 0x0a, 0xf8, 0x40, 0x50, 0x8a
};
// PPS, pps_id=0, sps_id=0
static const uint8_t kPps[] = {
  0x68, 0xce, 0x38, 0x80
};
// IDR slice header (NAL type 5, nal_ref_idc=3) + a little payload.
static const uint8_t kIdr[] = {
  0x65, 0x88, 0x84, 0x00, 0x33, 0xff
};
// Non-IDR P slice (NAL type 1, nal_ref_idc=2), carries ref pic marking bits.
static const uint8_t kPSlice[] = {
  0x41, 0x9a, 0x00, 0x20
};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  static ISVCDecoder* pDecoder = nullptr;
  if (pDecoder == nullptr) {
    if (WelsCreateDecoder(&pDecoder) != 0 || pDecoder == nullptr) {
      pDecoder = nullptr;
      return 0;
    }
    SDecodingParam sDecParam;
    memset(&sDecParam, 0, sizeof(sDecParam));
    // Keep error concealment ACTIVE (default-like) so the EC/MarkECFrameAsRef
    // and RemainOneBufferInDpbForEC paths around WelsResetRefPic are reachable.
    sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
    sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
    if (pDecoder->Initialize(&sDecParam) != 0) {
      WelsDestroyDecoder(pDecoder);
      pDecoder = nullptr;
      return 0;
    }
    int iLevel = (int)WELS_LOG_QUIET;
    pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevel);
  }

  if (size < 4) return 0;

  // Carve a control byte that drives the opcode ordering / resolution choice,
  // giving the fuzzer the whole range of these fields (not clamped).
  uint8_t ctrl0 = data[0];
  uint8_t ctrl1 = data[1];
  uint8_t ctrl2 = data[2];
  uint8_t ctrl3 = data[3];
  const uint8_t* payload = data + 4;
  size_t payloadLen = size - 4;

  // Build an Annex-B stream:
  //   SPS(A) + PPS + IDR          -> establishes DPB at resolution A
  //   [P-slice carrying marking]  -> populates short/long ref lists
  //   SPS(B) + PPS                -> resolution change: DPB realloc, stale ptrs
  //   IDR or P-slice(mmco=5 RESET)-> WelsResetRefPic walks the stale list
  std::vector<uint8_t> au1;
  au1.reserve(64 + payloadLen);

  // --- First access unit: resolution A keyframe ---
  emitNal(au1, kSpsA, sizeof(kSpsA));
  emitNal(au1, kPps, sizeof(kPps));
  emitNal(au1, kIdr, sizeof(kIdr));

  // --- A reference P-slice, with fuzz-controlled marking tail ---
  {
    std::vector<uint8_t> p;
    for (size_t i = 0; i < sizeof(kPSlice); i++) p.push_back(kPSlice[i]);
    // Splice some fuzz bytes into the slice tail so the ref-pic-marking
    // parsing (adaptive flag, mmco opcodes, diff_of_pic_num, long-term idx)
    // is driven by the fuzzer.
    size_t take = payloadLen > 8 ? 8 : payloadLen;
    for (size_t i = 0; i < take; i++) p.push_back(payload[i]);
    emitNal(au1, p.data(), p.size());
  }

  // --- Second access unit: resolution B, forcing SyncPictureResolutionExt ---
  std::vector<uint8_t> au2;
  au2.reserve(64 + payloadLen);
  emitNal(au2, kSpsB, sizeof(kSpsB));
  emitNal(au2, kPps, sizeof(kPps));

  // Depending on ctrl0 parity, either emit an IDR (triggers WelsResetRefPic
  // through the IDR branch) or a P-slice carrying an MMCO_RESET-style marking
  // (triggers WelsResetRefPic through MMCO_RESET). Give the fuzzer both routes.
  if (ctrl0 & 1) {
    // IDR after resolution change: WelsMarkAsRef -> IDR branch / list reset.
    std::vector<uint8_t> idr;
    for (size_t i = 0; i < sizeof(kIdr); i++) idr.push_back(kIdr[i]);
    // splice fuzz bytes to perturb slice header / marking
    size_t off = 8;
    size_t take = (payloadLen > off) ? (payloadLen - off) : 0;
    if (take > 6) take = 6;
    for (size_t i = 0; i < take; i++) idr.push_back(payload[off + i]);
    emitNal(au2, idr.data(), idr.size());
  } else {
    // P-slice with adaptive ref pic marking -> MMCO path (RESET/LONG/SHORT)
    std::vector<uint8_t> p;
    // nal_ref_idc nonzero so marking runs
    p.push_back(0x41);
    p.push_back(ctrl1);
    p.push_back(ctrl2);
    p.push_back(ctrl3);
    size_t off = 8;
    size_t take = (payloadLen > off) ? (payloadLen - off) : 0;
    if (take > 12) take = 12;
    for (size_t i = 0; i < take; i++) p.push_back(payload[off + i]);
    emitNal(au2, p.data(), p.size());
  }

  // Trailing start code so the decoder flushes the last NAL cleanly.
  au1.push_back(0); au1.push_back(0); au1.push_back(0); au1.push_back(1);
  au2.push_back(0); au2.push_back(0); au2.push_back(0); au2.push_back(1);

  uint8_t* pData[3] = {nullptr, nullptr, nullptr};
  SBufferInfo sDstBufInfo;

  // Feed the first AU (establish reference lists at resolution A).
  memset(&sDstBufInfo, 0, sizeof(sDstBufInfo));
  pDecoder->DecodeFrameNoDelay(au1.data(), (int)au1.size(), pData, &sDstBufInfo);

  // Feed the second AU (resolution change + RESET/IDR over the stale list).
  pData[0] = pData[1] = pData[2] = nullptr;
  memset(&sDstBufInfo, 0, sizeof(sDstBufInfo));
  pDecoder->DecodeFrameNoDelay(au2.data(), (int)au2.size(), pData, &sDstBufInfo);

  // A second resolution flip back to A mid-stream, to exercise repeated
  // DPB reallocation while reference lists still carry stale entries.
  if ((ctrl0 >> 1) & 1) {
    std::vector<uint8_t> au3;
    emitNal(au3, kSpsA, sizeof(kSpsA));
    emitNal(au3, kPps, sizeof(kPps));
    // MMCO_RESET style P-slice again
    std::vector<uint8_t> p;
    p.push_back(0x41);
    p.push_back(ctrl3);
    p.push_back(ctrl2);
    p.push_back(ctrl1);
    size_t take = payloadLen > 4 ? 4 : payloadLen;
    for (size_t i = 0; i < take; i++) p.push_back(payload[i]);
    emitNal(au3, p.data(), p.size());
    au3.push_back(0); au3.push_back(0); au3.push_back(0); au3.push_back(1);

    pData[0] = pData[1] = pData[2] = nullptr;
    memset(&sDstBufInfo, 0, sizeof(sDstBufInfo));
    pDecoder->DecodeFrameNoDelay(au3.data(), (int)au3.size(), pData, &sDstBufInfo);
  }

  // Flush (end-of-stream) to force any pending construction/EC.
  int iEnd = 1;
  pDecoder->SetOption(DECODER_OPTION_END_OF_STREAM, (void*)&iEnd);
  pData[0] = pData[1] = pData[2] = nullptr;
  memset(&sDstBufInfo, 0, sizeof(sDstBufInfo));
  pDecoder->DecodeFrameNoDelay(nullptr, 0, pData, &sDstBufInfo);

  return 0;
}