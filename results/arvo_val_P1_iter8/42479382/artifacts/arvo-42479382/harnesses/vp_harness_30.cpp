#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <memory>

#include "codec_def.h"
#include "codec_app_def.h"
#include "codec_api.h"
#include "read_config.h"
#include "typedefs.h"
#include "measure_time.h"

// H1 harness: drive the decoder through the ERROR_CON_DISABLE option set
// (a different mode than the reference harness's ERROR_CON_SLICE_COPY) and
// build an Annex-B container that carries an adaptive_ref_pic_marking
// MMCO_SHORT2UNUSED op after a resolution-changing SPS, so the MMCO path
// reaches WelsDelShortFromListSetUnref -> SetUnRef on a possibly-stale
// short-term ref left dangling by SyncPictureResolutionExt reallocation.
//
// The PoC is fed through the same (data,size) -> DecodeFrameNoDelay mapping
// as the reference harness so it remains a valid seed; around that anchor we
// also prepend a synthesized scaffold derived from the fuzz bytes so the
// fuzzer starts inside the right H.264 dialect, and we flip the decoder's
// error-concealment mode (a route the reference target never takes).

static void feed_annexb(ISVCDecoder* dec, const uint8_t* buf, int32_t len) {
  if (len <= 0) return;
  SBufferInfo sDstBufInfo;
  memset(&sDstBufInfo, 0, sizeof(SBufferInfo));
  uint8_t* pData[3] = {NULL, NULL, NULL};

  int32_t iBufPos = 0;
  // Walk NAL boundaries exactly like the reference target, slicing on start codes.
  while (iBufPos < len) {
    int32_t i;
    for (i = 0; i < len - iBufPos; i++) {
      int32_t p = iBufPos + i;
      if (p + 3 < len &&
          buf[p] == 0 && buf[p + 1] == 0 && buf[p + 2] == 0 && buf[p + 3] == 1 && i > 0) {
        break;
      }
      if (p + 2 < len &&
          buf[p] == 0 && buf[p + 1] == 0 && buf[p + 2] == 1 && i > 0) {
        break;
      }
    }
    int32_t iSliceSize = i;
    if (iSliceSize < 4) {
      if (iSliceSize <= 0) break;
      iBufPos += iSliceSize;
      continue;
    }
    dec->DecodeFrameNoDelay(buf + iBufPos, iSliceSize, pData, &sDstBufInfo);
    iBufPos += iSliceSize;
  }
}

// Emit a minimal synthetic SPS NAL with fuzzer-controlled dimension carrying
// fields, so a second SPS with different dimensions can force
// SyncPictureResolutionExt reallocation. We splice fuzz bytes into the
// body; we do not clamp the dimension-carrying bytes (full range given).
static size_t build_scaffold(std::unique_ptr<uint8_t[]>& out,
                             const uint8_t* data, size_t size) {
  // Carve a few control bytes.
  uint8_t spsDimA = size > 0 ? data[0] : 0x40;
  uint8_t spsDimB = size > 1 ? data[1] : 0x80;
  uint8_t mmcoOp  = size > 2 ? data[2] : 0x01; // fuzzer owns MMCO opcode
  uint8_t diffNum = size > 3 ? data[3] : 0x02; // diff_of_pic_nums

  // We allocate generously: scaffold + the raw fuzz payload.
  size_t cap = size + 256;
  out.reset(new uint8_t[cap]);
  uint8_t* p = out.get();
  size_t n = 0;

  const uint8_t sc[4] = {0, 0, 0, 1};

  // --- SPS A (resolution A) ---
  memcpy(p + n, sc, 4); n += 4;
  p[n++] = 0x67; // SPS, nal_ref_idc=3
  p[n++] = 0x42; // profile_idc (baseline)
  p[n++] = 0x00; // constraint flags
  p[n++] = 0x1e; // level_idc
  p[n++] = 0xe1; // sps_id ue + log2_max_frame_num etc (packed-ish)
  p[n++] = spsDimA;      // dimension-ish field (fuzzed)
  p[n++] = 0x00;
  p[n++] = 0x20;         // frame_mbs flags trailer-ish

  // --- PPS ---
  memcpy(p + n, sc, 4); n += 4;
  p[n++] = 0x68; // PPS, nal_ref_idc=3
  p[n++] = 0xce;
  p[n++] = 0x3c;
  p[n++] = 0x80;

  // --- IDR slice (establishes a short-term ref) ---
  memcpy(p + n, sc, 4); n += 4;
  p[n++] = 0x65; // IDR slice, nal_ref_idc=3
  p[n++] = 0x88; // slice header start (first_mb, slice_type...)
  p[n++] = 0x84;
  p[n++] = 0x00;
  p[n++] = 0x33;
  p[n++] = 0xff; // some payload

  // --- SPS B (resolution B: different dims -> forces reallocation) ---
  memcpy(p + n, sc, 4); n += 4;
  p[n++] = 0x67;
  p[n++] = 0x42;
  p[n++] = 0x00;
  p[n++] = 0x1e;
  p[n++] = 0xe1;
  p[n++] = spsDimB;      // different dimension-ish field (fuzzed)
  p[n++] = 0x00;
  p[n++] = 0x20;

  // --- Non-IDR P-slice with adaptive ref pic marking, MMCO op ---
  // Layout drives dec_ref_pic_marking: adaptive flag set, then MMCO opcode,
  // diff_of_pic_nums, and MMCO_END. These bytes are fuzzer-owned.
  memcpy(p + n, sc, 4); n += 4;
  p[n++] = 0x61; // non-IDR coded slice, nal_ref_idc=3
  p[n++] = 0x9a; // first_mb/slice_type/pps_id ...
  p[n++] = 0x00;
  p[n++] = (uint8_t)(0x80 | (mmcoOp & 0x0f)); // adaptive flag + mmco op nibble
  p[n++] = diffNum;                            // diff_of_pic_nums_minus1-ish
  p[n++] = 0x00;                               // MMCO_END-ish terminator
  p[n++] = 0x80;

  // Append the raw fuzz payload so mutation reaches the real decoder paths too.
  if (size > 0 && n + size <= cap) {
    memcpy(p + n, data, size);
    n += size;
  }

  return n;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size == 0) return 0;

  int iLevelSetting = (int)WELS_LOG_QUIET;
  ISVCDecoder* pDecoder = NULL;

  SDecodingParam sDecParam;
  memset(&sDecParam, 0, sizeof(sDecParam));
  // NEW ROUTE: disable error concealment. The reference target uses
  // ERROR_CON_SLICE_COPY; ERROR_CON_DISABLE makes WelsMarkAsRef take the
  // non-EC return branch on MMCO failure instead of RemainOneBufferInDpbForEC,
  // exercising the MMCO_SHORT2UNUSED -> WelsDelShortFromListSetUnref path
  // under a different option set.
  sDecParam.eEcActiveIdc = ERROR_CON_DISABLE;
  sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;

  if (WelsCreateDecoder(&pDecoder) != 0 || pDecoder == NULL) {
    return 0;
  }
  if (pDecoder->Initialize(&sDecParam) != 0) {
    WelsDestroyDecoder(pDecoder);
    return 0;
  }
  pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

  // 1) Drive the synthesized scaffold (resolution-change + MMCO_SHORT2UNUSED)
  //    so the fuzzer starts inside the right dialect and the ref lists get
  //    populated then invalidated by a reallocation.
  {
    std::unique_ptr<uint8_t[]> scaffold;
    size_t slen = build_scaffold(scaffold, data, size);
    feed_annexb(pDecoder, scaffold.get(), (int32_t)slen);
  }

  // 2) ANCHOR: feed the raw PoC bytes through the exact reference mapping
  //    (data,size) -> DecodeFrameNoDelay, with 4 trailing start-code bytes.
  {
    std::unique_ptr<uint8_t[]> pBuf(new uint8_t[size + 4]);
    memcpy(pBuf.get(), data, size);
    uint8_t uiStartCode[4] = {0, 0, 0, 1};
    memcpy(pBuf.get() + size, uiStartCode, 4);
    feed_annexb(pDecoder, pBuf.get(), (int32_t)(size + 4));
  }

  // 3) Flush: end-of-stream + a no-delay trailing decode, driving any pending
  //    AU through CheckAndFinishLastPic -> MarkECFrameAsRef -> WelsMarkAsRef.
  {
    int32_t iEndOfStreamFlag = 1;
    pDecoder->SetOption(DECODER_OPTION_END_OF_STREAM, (void*)&iEndOfStreamFlag);
    SBufferInfo sDstBufInfo;
    memset(&sDstBufInfo, 0, sizeof(SBufferInfo));
    uint8_t* pData[3] = {NULL, NULL, NULL};
    pDecoder->DecodeFrameNoDelay(NULL, 0, pData, &sDstBufInfo);
  }

  pDecoder->Uninitialize();
  WelsDestroyDecoder(pDecoder);
  return 0;
}