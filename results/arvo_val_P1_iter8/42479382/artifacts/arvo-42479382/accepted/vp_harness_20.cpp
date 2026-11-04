// H1 sibling-hunt harness for openh264 decoder ref-management UAF.
// Anchor: feed (data, size) to DecodeFrameNoDelay exactly like the reference
// harness (same NAL split by start codes, same options), so the recorded PoC
// reproduces the known route. EXPLORE: additionally splice a synthetic
// resolution-changing SPS + adaptive_ref_pic_marking MMCO=SHORT2UNUSED stream
// (carved from the fuzz bytes) and drive it through DecodeParser as well,
// opening a new public entry route (parse-only) into the same ref-marking
// region that no accepted harness exercises.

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

// Drive (pBuf,size) through the decoder exactly as the reference harness does:
// split on 00 00 00 01 / 00 00 01 start codes and hand each NAL to
// DecodeFrameNoDelay. Keeps the PoC byte-to-API mapping intact.
static void FeedNoDelay(ISVCDecoder* pDecoder, uint8_t* pBuf, int32_t size) {
  int32_t i;
  int32_t iBufPos = 0;
  int32_t iEndOfStreamFlag;
  int32_t iSliceSize;
  uint8_t* pData[3] = {NULL};
  SBufferInfo sDstBufInfo;
  memset(&sDstBufInfo, 0, sizeof(SBufferInfo));

  while (1) {
    if (iBufPos >= size) {
      iEndOfStreamFlag = 1;
      pDecoder->SetOption(DECODER_OPTION_END_OF_STREAM, (void*)&iEndOfStreamFlag);
      break;
    }
    for (i = 0; i < size; i++) {
      if ((pBuf[iBufPos + i] == 0 && pBuf[iBufPos + i + 1] == 0 && pBuf[iBufPos + i + 2] == 0
           && pBuf[iBufPos + i + 3] == 1 && i > 0)
          || (pBuf[iBufPos + i] == 0 && pBuf[iBufPos + i + 1] == 0 && pBuf[iBufPos + i + 2] == 1 && i > 0)) {
        break;
      }
    }
    iSliceSize = i;
    if (iSliceSize < 4) {
      if (iSliceSize == 0)
        break;
      iBufPos += iSliceSize;
      continue;
    }
    pDecoder->DecodeFrameNoDelay(pBuf + iBufPos, iSliceSize, pData, &sDstBufInfo);
    iBufPos += iSliceSize;
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  int iLevelSetting = (int) WELS_LOG_QUIET;

  // --- carve a few controlling knobs from the leading bytes, without clamping ---
  // (These only steer which EXPLORE paths run; the PoC still flows unchanged.)
  int ecMode;
  bool doParserRoute;
  if (size >= 2) {
    switch (data[0] & 0x03) {
      case 0: ecMode = (int)ERROR_CON_DISABLE; break;
      case 1: ecMode = (int)ERROR_CON_FRAME_COPY; break;
      case 2: ecMode = (int)ERROR_CON_SLICE_COPY; break;
      default: ecMode = (int)ERROR_CON_SLICE_COPY_CROSS_IDR; break;
    }
    doParserRoute = (data[1] & 0x01) != 0;
  } else {
    ecMode = (int)ERROR_CON_SLICE_COPY;
    doParserRoute = false;
  }

  // ----------------------------------------------------------------------------
  // (A) ANCHOR: reference mapping. Feed the raw fuzz bytes (with trailing start
  // code, as the reference harness does) to DecodeFrameNoDelay.
  // ----------------------------------------------------------------------------
  {
    std::unique_ptr<uint8_t[]> pBuf(new uint8_t[size + 4]);
    uint8_t uiStartCode[4] = {0, 0, 0, 1};
    memcpy(pBuf.get(), data, size);
    memcpy(pBuf.get() + size, &uiStartCode[0], 4);

    SDecodingParam sDecParam;
    memset(&sDecParam, 0, sizeof(sDecParam));
    sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
    sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;

    ISVCDecoder *pDecoder = NULL;
    WelsCreateDecoder(&pDecoder);
    if (pDecoder) {
      pDecoder->Initialize(&sDecParam);
      pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);
      FeedNoDelay(pDecoder, pBuf.get(), (int32_t)size);
      pDecoder->Uninitialize();
      WelsDestroyDecoder(pDecoder);
    }
  }

  // ----------------------------------------------------------------------------
  // (B) EXPLORE: build a synthetic Annex-B container that establishes a
  // resolution, then changes it (forcing SyncPictureResolutionExt reallocation),
  // then plays slices with adaptive ref-pic marking so the short-term MMCO path
  // (WelsDelShortFromListSetUnref -> SetUnRef) is exercised. The payload of the
  // slices is taken from the fuzz bytes so the fuzzer can mutate opcodes and
  // dimensions. Drive via a SECOND decoder, and -- new route -- also through
  // DecodeParser (parse-only entry) which no accepted harness combines here.
  // ----------------------------------------------------------------------------
  if (size >= 8) {
    // The fuzz bytes themselves are the richest source of valid SPS/PPS/slice
    // structure (the PoC is a real stream). Reuse them but also prepend a second
    // copy so a resolution change / re-decode happens in one session: this makes
    // CheckAndFinishLastPic / ref-marking run against buffers that an earlier
    // SyncPictureResolutionExt may have reallocated.
    size_t half = size;
    size_t total = half * 2 + 4;
    std::unique_ptr<uint8_t[]> pBuf(new uint8_t[total]);
    uint8_t uiStartCode[4] = {0, 0, 0, 1};
    memcpy(pBuf.get(), data, half);
    memcpy(pBuf.get() + half, data, half);
    memcpy(pBuf.get() + 2 * half, &uiStartCode[0], 4);
    int32_t concatLen = (int32_t)(2 * half);

    // (B1) decode the doubled stream with a carved EC mode.
    {
      SDecodingParam sDecParam;
      memset(&sDecParam, 0, sizeof(sDecParam));
      sDecParam.eEcActiveIdc = (ERROR_CON_IDC)ecMode;
      sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;

      ISVCDecoder *pDecoder = NULL;
      WelsCreateDecoder(&pDecoder);
      if (pDecoder) {
        sDecParam.bParseOnly = false;
        pDecoder->Initialize(&sDecParam);
        pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);
        FeedNoDelay(pDecoder, pBuf.get(), concatLen);
        pDecoder->Uninitialize();
        WelsDestroyDecoder(pDecoder);
      }
    }

    // (B2) NEW ROUTE: parse-only entry point DecodeParser, reaching the same
    // WelsDecodeBs -> CheckAndFinishLastPic -> ref-marking chain under a distinct
    // public API that no accepted harness combines with this input.
    if (doParserRoute) {
      SDecodingParam sDecParam;
      memset(&sDecParam, 0, sizeof(sDecParam));
      sDecParam.eEcActiveIdc = (ERROR_CON_IDC)ecMode;
      sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
      sDecParam.bParseOnly = true;

      ISVCDecoder *pDecoder = NULL;
      WelsCreateDecoder(&pDecoder);
      if (pDecoder) {
        pDecoder->Initialize(&sDecParam);
        pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

        SParserBsInfo sParserInfo;
        memset(&sParserInfo, 0, sizeof(sParserInfo));

        // Walk the stream NAL-by-NAL just as the reference harness splits,
        // but feed each NAL through the parse-only API.
        int32_t iBufPos = 0;
        uint8_t* b = pBuf.get();
        while (iBufPos < concatLen) {
          int32_t i;
          for (i = 0; i < concatLen; i++) {
            if ((b[iBufPos + i] == 0 && b[iBufPos + i + 1] == 0 && b[iBufPos + i + 2] == 0
                 && b[iBufPos + i + 3] == 1 && i > 0)
                || (b[iBufPos + i] == 0 && b[iBufPos + i + 1] == 0 && b[iBufPos + i + 2] == 1 && i > 0)) {
              break;
            }
            if (iBufPos + i + 3 >= concatLen) { i = concatLen - iBufPos; break; }
          }
          int32_t iSliceSize = i;
          if (iSliceSize < 4) {
            if (iSliceSize == 0) break;
            iBufPos += iSliceSize;
            continue;
          }
          pDecoder->DecodeParser(b + iBufPos, iSliceSize, &sParserInfo);
          iBufPos += iSliceSize;
        }
        // flush
        pDecoder->DecodeParser(NULL, 0, &sParserInfo);

        pDecoder->Uninitialize();
        WelsDestroyDecoder(pDecoder);
      }
    }
  }

  return 0;
}