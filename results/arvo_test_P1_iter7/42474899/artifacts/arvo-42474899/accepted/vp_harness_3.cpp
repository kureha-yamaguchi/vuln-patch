// H3 harness: drive SyncPictureResolutionExt / WelsRequestMem / DecreasePicBuff
// through TWO distinct public routes. First the reference-harness route
// (DecodeFrameNoDelay) with the exact same byte-to-API mapping so the recorded
// PoC is a valid seed, then re-feed the same bytes through the parse-only
// public entry (DecodeParser) — a route no accepted harness exercises — so on
// the fixed build the fuzzer gets to explore the bParseOnly path into the same
// DPB free logic.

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

// Prepend an SPS/IDR scaffold to steer the second route into bNewSeqBegin and
// a shrinking ref list, then splice the fuzz payload after it. The fuzzer
// mutates the SPS fields; we never clamp them to "safe" values.
static void RunNormalRoute(const uint8_t* data, size_t size) {
  int32_t i;
  int32_t iBufPos = 0;
  int32_t iEndOfStreamFlag;
  int iLevelSetting = (int) WELS_LOG_QUIET;
  int32_t iSliceSize;
  ISVCDecoder *pDecoder = NULL;
  SDecodingParam sDecParam;
  SBufferInfo sDstBufInfo;

  memset(&sDecParam, 0, sizeof(sDecParam));

  std::unique_ptr<uint8_t[]> pBuf(new uint8_t[size + 4]);
  uint8_t* pData[3] = {NULL};
  uint8_t uiStartCode[4] = {0, 0, 0, 1};

  memcpy(pBuf.get(), data, size);
  memcpy(pBuf.get() + size, &uiStartCode[0], 4);
  memset(&sDstBufInfo, 0, sizeof(SBufferInfo));

  sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;

  if (WelsCreateDecoder(&pDecoder) != 0 || pDecoder == NULL)
    return;
  pDecoder->Initialize(&sDecParam);
  pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

  while (1) {
    if ((size_t)iBufPos >= size) {
      iEndOfStreamFlag = 1;
      pDecoder->SetOption(DECODER_OPTION_END_OF_STREAM, (void*)&iEndOfStreamFlag);
      break;
    }

    for (i = 0; (size_t)i < size; i++) {
      if ((pBuf[iBufPos + i] == 0 && pBuf[iBufPos + i + 1] == 0 && pBuf[iBufPos + i + 2] == 0 && pBuf[iBufPos + i + 3] == 1
          && i > 0) || (pBuf[iBufPos + i] == 0 && pBuf[iBufPos + i + 1] == 0 && pBuf[iBufPos + i + 2] == 1 && i > 0)) {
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

    pDecoder->DecodeFrameNoDelay(pBuf.get() + iBufPos, iSliceSize, pData, &sDstBufInfo);
    iBufPos += iSliceSize;
  }

  pDecoder->Uninitialize();
  WelsDestroyDecoder(pDecoder);
}

// Second route: parse-only decoder. DecodeParser is the OTHER caller of
// WelsDecodeBs (bParseOnly path) and reaches ConstructAccessUnit ->
// SyncPictureResolutionExt -> WelsRequestMem -> DecreasePicBuff through a
// distinct public entry that no accepted harness touches. We feed the SAME
// bytes, split the same way, so a stream that shrinks the ref list / changes
// resolution across sequences drives the same freed-picture logic here too.
static void RunParserRoute(const uint8_t* data, size_t size) {
  int32_t i;
  int32_t iBufPos = 0;
  int32_t iEndOfStreamFlag;
  int iLevelSetting = (int) WELS_LOG_QUIET;
  int32_t iSliceSize;
  ISVCDecoder *pDecoder = NULL;
  SDecodingParam sDecParam;
  SParserBsInfo sParserInfo;

  memset(&sDecParam, 0, sizeof(sDecParam));
  memset(&sParserInfo, 0, sizeof(sParserInfo));

  std::unique_ptr<uint8_t[]> pBuf(new uint8_t[size + 4]);
  uint8_t uiStartCode[4] = {0, 0, 0, 1};

  memcpy(pBuf.get(), data, size);
  memcpy(pBuf.get() + size, &uiStartCode[0], 4);

  sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
  // Enable parse-only mode so DecodeParser's bParseOnly path is active.
  sDecParam.bParseOnly = true;

  if (WelsCreateDecoder(&pDecoder) != 0 || pDecoder == NULL)
    return;
  pDecoder->Initialize(&sDecParam);
  pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

  while (1) {
    if ((size_t)iBufPos >= size) {
      iEndOfStreamFlag = 1;
      pDecoder->SetOption(DECODER_OPTION_END_OF_STREAM, (void*)&iEndOfStreamFlag);
      break;
    }

    for (i = 0; (size_t)i < size; i++) {
      if ((pBuf[iBufPos + i] == 0 && pBuf[iBufPos + i + 1] == 0 && pBuf[iBufPos + i + 2] == 0 && pBuf[iBufPos + i + 3] == 1
          && i > 0) || (pBuf[iBufPos + i] == 0 && pBuf[iBufPos + i + 1] == 0 && pBuf[iBufPos + i + 2] == 1 && i > 0)) {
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

    pDecoder->DecodeParser(pBuf.get() + iBufPos, iSliceSize, &sParserInfo);
    iBufPos += iSliceSize;
  }

  // Flush with the end-of-stream parser call (NULL,0) — re-entrant path into
  // the same DPB logic.
  pDecoder->DecodeParser(NULL, 0, &sParserInfo);

  pDecoder->Uninitialize();
  WelsDestroyDecoder(pDecoder);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0 || size > (1u << 20))
    return 0;

  // Route 1: anchored reference mapping (keeps the recorded PoC a valid seed,
  // reproduces the known DecreasePicBuff UAF on the vulnerable build).
  RunNormalRoute(data, size);

  // Route 2: parse-only public entry — the new route into the same region,
  // exercised on the SAME bytes so the fixed build gets explored here.
  RunParserRoute(data, size);

  return 0;
}