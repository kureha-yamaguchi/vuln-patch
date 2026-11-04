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

// Build minimal Annex-B H.264 NAL units with a start code prefix.
static void appendStartCode(std::vector<uint8_t>& out) {
  out.push_back(0x00);
  out.push_back(0x00);
  out.push_back(0x00);
  out.push_back(0x01);
}

// Append a raw NAL payload (already EBSP-safe-ish) with preceding start code.
static void appendNal(std::vector<uint8_t>& out, const uint8_t* p, size_t n) {
  appendStartCode(out);
  for (size_t i = 0; i < n; i++) out.push_back(p[i]);
}

// A tiny baseline SPS (profile_idc=66) with given mb width/height encoded via
// pic_width_in_mbs_minus1 / pic_height_in_map_units_minus1. We hand-build the
// RBSP bits. To keep this robust against exact bit layout we rely on fixed
// pre-measured byte templates and splice the dimension bytes.
//
// Rather than hand-encode exp-golomb (fragile), we use two fixed, known-good
// SPS blobs for two different resolutions produced offline-equivalent here as
// literal templates, and let the fuzzer perturb reference-marking fields in the
// slice NALs where the UAF-relevant state lives.

// SPS for resolution A (small). profile 66, level 10, seq_param_set_id 0.
static const uint8_t kSpsA[] = {
  0x67, 0x42, 0x00, 0x0a, 0xf8, 0x41, 0xa2
};
// SPS for resolution B (different dimensions) -> triggers SyncPictureResolutionExt.
static const uint8_t kSpsB[] = {
  0x67, 0x42, 0x00, 0x0a, 0xd9, 0x00, 0x83, 0x3f, 0x60
};
// PPS, pps_id 0, sps_id 0.
static const uint8_t kPps[] = {
  0x68, 0xce, 0x3c, 0x80
};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Need a few controlling bytes.
  if (size < 8) return 0;

  // Carve controlling fields -- give the fuzzer the full range (no clamping).
  // These drive MMCO_SHORT2LONG: iLongTermFrameIdx (colliding idx) and the
  // short frame_num, plus a selector between resolution-change ordering.
  uint8_t longTermIdx   = data[0]; // iLongTermFrameIdx -> colliding long-term index
  uint8_t shortFrameNum = data[1]; // short frame_num feeding the MMCO
  uint8_t nalRefIdc     = data[2]; // uiNalRefIdc / NeedErrorCon state driver
  uint8_t ecMode        = data[3]; // error concealment mode selector
  uint8_t flipOrder     = data[4]; // swap which SPS comes first
  uint8_t slice2Mmco    = data[5]; // extra mmco byte for second slice
  uint8_t slice1Qp      = data[6]; // perturb slice_qp_delta region
  uint8_t extra         = data[7];

  const uint8_t* payload = data + 8;
  size_t payloadLen = size - 8;

  static ISVCDecoder* pDecoder = NULL;
  static bool inited = false;

  if (!inited) {
    SDecodingParam sDecParam;
    memset(&sDecParam, 0, sizeof(sDecParam));
    sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
    sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;

    if (WelsCreateDecoder(&pDecoder) != 0 || pDecoder == NULL) {
      pDecoder = NULL;
      return 0;
    }
    if (pDecoder->Initialize(&sDecParam) != 0) {
      WelsDestroyDecoder(pDecoder);
      pDecoder = NULL;
      return 0;
    }
    int iLevel = (int)WELS_LOG_QUIET;
    pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevel);
    inited = true;
  }
  if (pDecoder == NULL) return 0;

  // Drive the error-concealment mode via the public option path. This keeps
  // eEcActiveIdc != ERROR_CON_DISABLE on some iterations (reaching MarkECFrameAsRef /
  // RemainOneBufferInDpbForEC siblings) and DISABLE on others.
  {
    int ec;
    switch (ecMode & 0x3) {
      case 0: ec = ERROR_CON_DISABLE; break;
      case 1: ec = ERROR_CON_FRAME_COPY; break;
      case 2: ec = ERROR_CON_SLICE_COPY; break;
      default: ec = ERROR_CON_SLICE_MV_COPY_CROSS_IDR; break;
    }
    pDecoder->SetOption(DECODER_OPTION_ERROR_CON_IDC, &ec);
  }

  // Build an Annex-B stream:
  //   SPS(res A) + PPS + IDR slice   -> establishes a DPB at resolution A and a reference
  //   P slice establishing a long-term ref (mmco carve)
  //   SPS(res B) + PPS               -> triggers SyncPictureResolutionExt + DPB realloc
  //   P slice with MMCO_SHORT2LONG reusing the same long_term_frame_idx
  //
  // The reference-marking fields reachable through ParseDecRefPicMarking come from
  // the slice NAL payloads, which we take largely from the fuzz payload so the
  // decoder parses real adaptive marking bits (bAdaptiveRefPicMarkingModeFlag,
  // sMmcoRef[].uiMmcoType=3, iLongTermFrameIdx, iDiffOfPicNum) from fuzzed data.
  std::vector<uint8_t> stream;
  stream.reserve(payloadLen + 128);

  const uint8_t* firstSps = (flipOrder & 1) ? kSpsB : kSpsA;
  size_t firstSpsLen      = (flipOrder & 1) ? sizeof(kSpsB) : sizeof(kSpsA);
  const uint8_t* secondSps = (flipOrder & 1) ? kSpsA : kSpsB;
  size_t secondSpsLen      = (flipOrder & 1) ? sizeof(kSpsA) : sizeof(kSpsB);

  // --- AU 1: SPS(A) PPS ---
  appendNal(stream, firstSps, firstSpsLen);
  appendNal(stream, kPps, sizeof(kPps));

  // --- IDR slice NAL ---
  // nal_unit_type 5 (IDR), nal_ref_idc nonzero.
  {
    std::vector<uint8_t> nal;
    uint8_t hdr = (uint8_t)(((nalRefIdc & 0x3) << 5) | 0x05);
    if ((hdr & 0x1f) != 5) hdr = (uint8_t)((hdr & 0xe0) | 5);
    if ((hdr & 0x60) == 0) hdr |= 0x60; // ensure nal_ref_idc > 0 for IDR
    nal.push_back(hdr);
    // slice header + some payload carved from fuzz data
    nal.push_back(0x88);            // first_mb=0, slice_type/pps start bits
    nal.push_back(slice1Qp);
    nal.push_back(shortFrameNum);
    nal.push_back(longTermIdx);
    nal.push_back(extra);
    // splice some payload
    size_t take = payloadLen < 24 ? payloadLen : 24;
    for (size_t i = 0; i < take; i++) nal.push_back(payload[i]);
    appendNal(stream, nal.data(), nal.size());
  }

  // --- AU 2: a P slice that establishes a long-term reference (nal_ref_idc > 0) ---
  {
    std::vector<uint8_t> nal;
    uint8_t hdr = (uint8_t)(0x60 | 0x01); // nal_ref_idc=3, type 1 (non-IDR slice)
    nal.push_back(hdr);
    nal.push_back(0x9a);           // slice header bits
    nal.push_back(shortFrameNum);
    nal.push_back(longTermIdx);    // controls long_term_frame_idx region
    nal.push_back(slice2Mmco);     // adaptive marking / mmco bytes
    size_t off = payloadLen > 24 ? 24 : payloadLen;
    size_t take = (payloadLen - off) < 24 ? (payloadLen - off) : 24;
    for (size_t i = 0; i < take; i++) nal.push_back(payload[off + i]);
    appendNal(stream, nal.data(), nal.size());
  }

  // --- AU 3: SPS(B) PPS  -> resolution change forces DPB reallocation / FreePicture ---
  appendNal(stream, secondSps, secondSpsLen);
  appendNal(stream, kPps, sizeof(kPps));

  // --- AU 4: P slice with MMCO_SHORT2LONG (type 3) reusing the same long_term_frame_idx.
  // After the realloc above the short/long reference lists may still hold stale
  // SPicture pointers; MarkAsLongTerm -> WelsDelLongFromListSetUnref -> SetUnRef
  // then writes freed memory.
  {
    std::vector<uint8_t> nal;
    uint8_t hdr = (uint8_t)(0x60 | 0x01); // nal_ref_idc>0, non-IDR
    nal.push_back(hdr);
    nal.push_back(0x9a);
    nal.push_back(shortFrameNum);
    // Craft an adaptive_ref_pic_marking region that selects MMCO type 3.
    // The exact exp-golomb packing is parsed by ParseDecRefPicMarking; we feed
    // the fuzzed longTermIdx so the colliding index is fuzzer-controlled and
    // never clamped.
    nal.push_back(0x03);           // bias toward mmco=3 nibble
    nal.push_back(longTermIdx);    // iLongTermFrameIdx -> collision target
    nal.push_back(shortFrameNum);  // iDiffOfPicNum region -> iShortFrameNum
    nal.push_back(slice2Mmco);
    size_t off = payloadLen > 48 ? 48 : payloadLen;
    size_t take = (payloadLen - off);
    if (take > 48) take = 48;
    for (size_t i = 0; i < take; i++) nal.push_back(payload[off + i]);
    appendNal(stream, nal.data(), nal.size());
  }

  // Route in through DecodeFrame2 directly (distinct public entry; the reference
  // harness used DecodeFrameNoDelay). Feed the whole constructed AU stream.
  uint8_t* pData[3] = {NULL, NULL, NULL};
  SBufferInfo sDstBufInfo;
  memset(&sDstBufInfo, 0, sizeof(sDstBufInfo));

  pDecoder->DecodeFrame2(stream.data(), (int)stream.size(), pData, &sDstBufInfo);

  // Flush pending picture (no-delay semantics): second call with NULL,0.
  memset(&sDstBufInfo, 0, sizeof(sDstBufInfo));
  pData[0] = pData[1] = pData[2] = NULL;
  pDecoder->DecodeFrame2(NULL, 0, pData, &sDstBufInfo);

  // Signal end-of-stream so any buffered AU boundary logic (CheckAndFinishLastPic
  // -> MarkECFrameAsRef path) runs.
  int eos = 1;
  pDecoder->SetOption(DECODER_OPTION_END_OF_STREAM, (void*)&eos);
  memset(&sDstBufInfo, 0, sizeof(sDstBufInfo));
  pData[0] = pData[1] = pData[2] = NULL;
  pDecoder->DecodeFrame2(NULL, 0, pData, &sDstBufInfo);

  return 0;
}