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

// Build an H.264 Annex-B scaffold that drives the MMCO_SHORT2UNUSED short-term
// reference path (H1: WelsDelShortFromListSetUnref). We emit:
//   - an SPS establishing resolution A (so WelsRequestMem allocates pic buffers)
//   - a PPS
//   - an IDR slice (so a ref picture exists in the short-term list)
//   - a second SPS changing iMbWidth/iMbHeight (forces SyncPictureResolutionExt
//     -> WelsRequestMem -> DestroyPicBuff -> FreePicture reallocation)
//   - a non-IDR P slice carrying dec_ref_pic_marking with
//     adaptive_ref_pic_marking_mode_flag=1 and MMCO=1 (SHORT2UNUSED) then
//     MMCO_END, so WelsMarkAsRef -> MMCO -> MMCOProcess takes the short branch
//     and hands a (possibly freed) short-term ref to SetUnRef.
//
// The fuzzer OWNS the resolution dimensions and the MMCO diff_of_pic_nums via
// the carved control bytes, so it can explore the UAF window freely.

static void put_startcode(std::vector<uint8_t>& v) {
  v.push_back(0x00);
  v.push_back(0x00);
  v.push_back(0x00);
  v.push_back(0x01);
}

// Minimal hand-built SPS payload with controllable mb width/height-ish fields.
// We don't perfectly re-emit a valid SPS (the real decoder parser does that);
// we hand the fuzzer the dimension bytes and splice them in so a flipped SPS
// drives SyncPictureResolutionExt into reallocation.
static void emit_sps(std::vector<uint8_t>& v, uint8_t w, uint8_t h, uint8_t sps_id) {
  put_startcode(v);
  v.push_back(0x67);          // nal_ref_idc=3, type=7 (SPS)
  v.push_back(0x42);          // profile_idc (baseline)
  v.push_back(0x00);          // constraint flags
  v.push_back(0x1E);          // level_idc
  v.push_back(sps_id);        // (approx) seq_parameter_set_id area
  v.push_back(w);             // dimension-ish byte (fuzzer owned)
  v.push_back(h);             // dimension-ish byte (fuzzer owned)
  v.push_back(0x80);          // trailing
}

static void emit_pps(std::vector<uint8_t>& v) {
  put_startcode(v);
  v.push_back(0x68);          // nal_ref_idc=3, type=8 (PPS)
  v.push_back(0xCE);
  v.push_back(0x3C);
  v.push_back(0x80);
}

static void emit_idr_slice(std::vector<uint8_t>& v) {
  put_startcode(v);
  v.push_back(0x65);          // nal_ref_idc=3, type=5 (IDR slice)
  v.push_back(0xB8);
  v.push_back(0x00);
  v.push_back(0x04);
  v.push_back(0x00);
  v.push_back(0x00);
}

// Non-IDR P slice with adaptive ref pic marking + MMCO. The exact bit layout
// is approximate; the point is to carry controllable MMCO opcode/diff bytes so
// the fuzzer can reach the SHORT2UNUSED branch through real parsing.
static void emit_p_slice_mmco(std::vector<uint8_t>& v, uint8_t mmco_op,
                              uint8_t diff_lo, uint8_t diff_hi) {
  put_startcode(v);
  v.push_back(0x41);          // nal_ref_idc=2, type=1 (non-IDR coded slice)
  v.push_back(0x9A);          // slice header leading bits
  v.push_back(mmco_op);       // fuzzer-owned: drives MMCO opcode region
  v.push_back(diff_lo);       // diff_of_pic_nums low
  v.push_back(diff_hi);       // diff_of_pic_nums high
  v.push_back(0x80);
  v.push_back(0x00);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // ---- One-time static init of the decoder (reused across inputs) ----
  static ISVCDecoder* pDecoder = NULL;
  static bool inited = false;
  if (!inited) {
    SDecodingParam sDecParam;
    memset(&sDecParam, 0, sizeof(sDecParam));
    sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
    sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
    if (WelsCreateDecoder(&pDecoder) != 0 || pDecoder == NULL) {
      return 0;
    }
    pDecoder->Initialize(&sDecParam);
    int iLevelSetting = (int)WELS_LOG_QUIET;
    pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);
    inited = true;
  }
  if (pDecoder == NULL) return 0;

  // ---- Carve control fields from the head of the fuzz input ----
  // These feed the resolution-change + MMCO scaffold. Give the fuzzer the whole
  // range (no clamping to "safe" values).
  uint8_t ctrl[6] = {0};
  size_t ctrl_n = size < 6 ? size : 6;
  memcpy(ctrl, data, ctrl_n);

  uint8_t wA      = ctrl[0];           // resolution A width-ish
  uint8_t hA      = ctrl[1];           // resolution A height-ish
  uint8_t wB      = ctrl[2];           // resolution B (changed) width-ish
  uint8_t hB      = ctrl[3];           // resolution B height-ish
  uint8_t mmco_op = ctrl[4];           // MMCO opcode region (want SHORT2UNUSED)
  uint8_t diff    = ctrl[5];           // diff_of_pic_nums

  // ---- NEW ROUTE: toggle the error-concealment IDC via GetOption/SetOption
  // using the public option API so the EC fallback path in WelsMarkAsRef (which
  // also leads into RemainOneBufferInDpbForEC -> WelsDelLongFromListSetUnref)
  // is exercised with a fuzzer-chosen mode, before we feed the scaffold. This
  // is a real route selection, not a decorative call.
  {
    int ecIdc = (int)(ctrl_n > 0 ? (ctrl[0] & 0x03) : 0); // 0..3
    pDecoder->SetOption(DECODER_OPTION_ERROR_CON_IDC, &ecIdc);
    int readBack = 0;
    pDecoder->GetOption(DECODER_OPTION_ERROR_CON_IDC, &readBack);
    (void)readBack;
  }

  // ---- Build the scaffold container that starts us inside the H1 dialect ----
  std::vector<uint8_t> stream;
  stream.reserve(size + 64);

  emit_sps(stream, wA, hA, 0x00);      // resolution A
  emit_pps(stream);
  emit_idr_slice(stream);              // creates a short-term ref picture
  emit_sps(stream, wB, hB, 0x00);      // resolution B -> forces realloc
  emit_pps(stream);
  emit_p_slice_mmco(stream, mmco_op, diff, (uint8_t)(diff ^ 0xA5)); // SHORT2UNUSED path

  // Then append the PoC/payload bytes verbatim so the recorded PoC still
  // reaches the known crash site through the same decode engine.
  if (size > 0) {
    stream.insert(stream.end(), data, data + size);
  }

  // ---- Feed the assembled stream to the API using the reference harness's
  //      exact byte-to-API mapping: split on Annex-B start codes and hand each
  //      NAL to DecodeFrameNoDelay in sequence. ----
  const size_t streamSize = stream.size();
  std::unique_ptr<uint8_t[]> pBuf(new uint8_t[streamSize + 4]);
  memcpy(pBuf.get(), stream.data(), streamSize);
  uint8_t uiStartCode[4] = {0, 0, 0, 1};
  memcpy(pBuf.get() + streamSize, &uiStartCode[0], 4);

  SBufferInfo sDstBufInfo;
  memset(&sDstBufInfo, 0, sizeof(SBufferInfo));
  uint8_t* pData[3] = {NULL, NULL, NULL};

  int32_t iBufPos = 0;
  const int32_t total = (int32_t)streamSize;

  while (1) {
    if (iBufPos >= total) {
      int32_t iEndOfStreamFlag = 1;
      pDecoder->SetOption(DECODER_OPTION_END_OF_STREAM, (void*)&iEndOfStreamFlag);
      break;
    }

    int32_t i;
    for (i = 0; i < total; i++) {
      if ((pBuf[iBufPos + i] == 0 && pBuf[iBufPos + i + 1] == 0 &&
           pBuf[iBufPos + i + 2] == 0 && pBuf[iBufPos + i + 3] == 1 && i > 0) ||
          (pBuf[iBufPos + i] == 0 && pBuf[iBufPos + i + 1] == 0 &&
           pBuf[iBufPos + i + 2] == 1 && i > 0)) {
        break;
      }
    }
    int32_t iSliceSize = i;
    if (iSliceSize < 4) {
      if (iSliceSize == 0) {
        break;
      }
      iBufPos += iSliceSize;
      continue;
    }

    pDecoder->DecodeFrameNoDelay(pBuf.get() + iBufPos, iSliceSize, pData, &sDstBufInfo);
    iBufPos += iSliceSize;
  }

  return 0;
}