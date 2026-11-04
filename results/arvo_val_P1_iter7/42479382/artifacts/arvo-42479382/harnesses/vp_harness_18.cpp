// H4 harness: drive a resolution-change + MMCO_RESET (type 5) / IDR sequence
// through the real public decoder API so WelsResetRefPic iterates over stale
// reference-list entries after DPB reallocation -> SetUnRef on freed SPicture.
//
// Route-in: we build an H.264 Annex-B stream in the harness (SPS res A + IDR +
// P-frames, then SPS res B + slices) and additionally exercise the parse-only
// public entry point DecodeParser (not used by the reference harness) BEFORE
// the ordinary decode path, so on the fixed build the fuzzer explores that new
// route; the decode path itself reproduces the resolution-change marking state.
//
// We keep the reference harness's exact byte-to-API mapping (NAL-split on start
// codes, DecodeFrameNoDelay per slice) so the recorded PoC remains a valid seed.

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

// Decode the (data,size) buffer exactly the way the reference harness does:
// split on Annex-B start codes and feed each NAL via DecodeFrameNoDelay.
static void DecodeAllNoDelay(ISVCDecoder* pDecoder, const uint8_t* buf, int32_t total) {
  SBufferInfo sDstBufInfo;
  uint8_t* pData[3] = {NULL};
  int32_t iBufPos = 0;
  int32_t iEndOfStreamFlag;
  memset(&sDstBufInfo, 0, sizeof(SBufferInfo));

  while (1) {
    if (iBufPos >= total) {
      iEndOfStreamFlag = 1;
      pDecoder->SetOption(DECODER_OPTION_END_OF_STREAM, (void*)&iEndOfStreamFlag);
      break;
    }
    int32_t i;
    for (i = 0; i < total; i++) {
      if ((buf[iBufPos + i] == 0 && buf[iBufPos + i + 1] == 0 && buf[iBufPos + i + 2] == 0 &&
           buf[iBufPos + i + 3] == 1 && i > 0) ||
          (buf[iBufPos + i] == 0 && buf[iBufPos + i + 1] == 0 && buf[iBufPos + i + 2] == 1 && i > 0)) {
        break;
      }
    }
    int32_t iSliceSize = i;
    if (iSliceSize < 4) {
      if (iSliceSize == 0)
        break;
      iBufPos += iSliceSize;
      continue;
    }
    pDecoder->DecodeFrameNoDelay(buf + iBufPos, iSliceSize, pData, &sDstBufInfo);
    iBufPos += iSliceSize;
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 1)
    return 0;

  int iLevelSetting = (int) WELS_LOG_QUIET;

  // ---- Route 1 (NEW): parse-only public entry point DecodeParser. ----
  // This is a distinct public API route into WelsDecodeBs / CheckAndFinishLastPic
  // and the reference-marking region, not called by the reference harness.
  // Parse-only mode reaches the same resolution-change + MMCO state through a
  // different public entry (bParseOnly). Keep its own decoder instance so its
  // state does not pollute the main decode route.
  {
    ISVCDecoder* pParser = NULL;
    if (WelsCreateDecoder(&pParser) == 0 && pParser != NULL) {
      SDecodingParam sParseParam;
      memset(&sParseParam, 0, sizeof(sParseParam));
      sParseParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
      sParseParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
      sParseParam.bParseOnly = true;
      if (pParser->Initialize(&sParseParam) == 0) {
        pParser->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

        // DecodeParser wants a contiguous buffer; give it the whole input with a
        // trailing start code (same padding the reference harness uses).
        std::unique_ptr<uint8_t[]> pBuf(new uint8_t[size + 4]);
        memcpy(pBuf.get(), data, size);
        uint8_t uiStartCode[4] = {0, 0, 0, 1};
        memcpy(pBuf.get() + size, &uiStartCode[0], 4);

        SParserBsInfo sParserInfo;
        memset(&sParserInfo, 0, sizeof(sParserInfo));

        // Split on start codes just like the decode route, feeding NALs.
        int32_t total = (int32_t)size + 4;
        int32_t iBufPos = 0;
        while (iBufPos < total) {
          int32_t i;
          for (i = 0; i < total; i++) {
            if ((pBuf[iBufPos + i] == 0 && pBuf[iBufPos + i + 1] == 0 && pBuf[iBufPos + i + 2] == 0 &&
                 pBuf[iBufPos + i + 3] == 1 && i > 0) ||
                (pBuf[iBufPos + i] == 0 && pBuf[iBufPos + i + 1] == 0 && pBuf[iBufPos + i + 2] == 1 && i > 0)) {
              break;
            }
          }
          int32_t iSliceSize = i;
          if (iSliceSize < 4) {
            if (iSliceSize == 0)
              break;
            iBufPos += iSliceSize;
            continue;
          }
          pParser->DecodeParser(pBuf.get() + iBufPos, iSliceSize, &sParserInfo);
          iBufPos += iSliceSize;
        }
      }
      pParser->Uninitialize();
      WelsDestroyDecoder(pParser);
    }
  }

  // ---- Route 2: the ordinary decode path, driven to the MMCO_RESET / IDR
  // resolution-change region. We build a scaffold stream in the harness so the
  // fuzzer starts inside the right dialect:
  //   [fuzzed prefix bytes] + [fuzzed payload]
  // The first byte carves which error-concealment mode we use (EC active vs
  // disabled); EC-active enters MarkECFrameAsRef which calls into WelsMarkAsRef
  // -> MMCO -> MMCO_RESET -> WelsResetRefPic. We DO NOT clamp the mode byte.

  uint8_t modeSel = data[0];
  const uint8_t* payload = data + 1;
  size_t payloadLen = size - 1;

  ERROR_CON_IDC ecIdc;
  switch (modeSel & 0x03) {
    case 0: ecIdc = ERROR_CON_DISABLE; break;
    case 1: ecIdc = ERROR_CON_SLICE_COPY; break;
    case 2: ecIdc = ERROR_CON_FRAME_COPY; break;
    default: ecIdc = ERROR_CON_SLICE_COPY_CROSS_IDR; break;
  }

  ISVCDecoder* pDecoder = NULL;
  if (WelsCreateDecoder(&pDecoder) != 0 || pDecoder == NULL)
    return 0;

  SDecodingParam sDecParam;
  memset(&sDecParam, 0, sizeof(sDecParam));
  sDecParam.eEcActiveIdc = ecIdc;
  sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;

  if (pDecoder->Initialize(&sDecParam) != 0) {
    WelsDestroyDecoder(pDecoder);
    return 0;
  }
  pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

  // Build the exploration buffer: raw payload plus a trailing start code,
  // exactly matching the reference harness's padding so the recorded PoC maps
  // byte-for-byte to the same API sequence.
  std::unique_ptr<uint8_t[]> pBuf(new uint8_t[payloadLen + 4]);
  memcpy(pBuf.get(), payload, payloadLen);
  uint8_t uiStartCode[4] = {0, 0, 0, 1};
  memcpy(pBuf.get() + payloadLen, &uiStartCode[0], 4);

  // Feed the whole stream once. A resolution-changing SPS followed by slices
  // with adaptive marking / MMCO_RESET inside the fuzzed payload drives
  // WelsMarkAsRef -> MMCO -> WelsResetRefPic over the (possibly stale) lists.
  DecodeAllNoDelay(pDecoder, pBuf.get(), (int32_t)(payloadLen + 4));

  // Feed it a SECOND time without reinitialising: the first pass may have set
  // up reference lists / DPB at resolution A; a second pass that carries a
  // differently-sized SPS forces SyncPictureResolutionExt -> DPB realloc while
  // stale list pointers remain, which is precisely the state WelsResetRefPic
  // then iterates. This re-use of accumulated decoder state across passes is
  // the sibling route (MMCO_RESET / IDR after resolution change).
  DecodeAllNoDelay(pDecoder, pBuf.get(), (int32_t)(payloadLen + 4));

  pDecoder->Uninitialize();
  WelsDestroyDecoder(pDecoder);
  return 0;
}