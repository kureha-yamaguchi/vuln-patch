// TODO: This should be moved to the openh264 repo.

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

// This harness opens a DIFFERENT public route into the same touched region
// (WelsRequestMem / SyncPictureResolutionExt / DecreasePicBuff) than the
// reference harness: it also exercises the DecodeParser (bParseOnly) entry
// point, which reaches WelsDecodeBs -> ConstructAccessUnit ->
// SyncPictureResolutionExt -> WelsRequestMem -> DecreasePicBuff through a
// code path the ordinary DecodeFrameNoDelay path does not fully share.
//
// We keep the reference harness's exact byte-to-API mapping for the main
// decode so the recorded PoC remains a valid seed and still drives the DPB
// re-allocation logic, then we additionally feed the same NAL stream through
// a second, parse-only decoder instance.

static void RunDecodePath (const uint8_t* pBuf, int32_t size) {
  int32_t i;
  int32_t iBufPos = 0;
  int32_t iEndOfStreamFlag;
  int iLevelSetting = (int) WELS_LOG_QUIET;
  int32_t iSliceSize;
  ISVCDecoder *pDecoder = NULL;
  SDecodingParam sDecParam;
  SBufferInfo sDstBufInfo;
  uint8_t* pData[3] = {NULL};

  memset (&sDecParam, 0, sizeof (sDecParam));
  memset (&sDstBufInfo, 0, sizeof (SBufferInfo));

  sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;

  if (WelsCreateDecoder (&pDecoder) != 0 || pDecoder == NULL)
    return;
  if (pDecoder->Initialize (&sDecParam) != 0) {
    WelsDestroyDecoder (pDecoder);
    return;
  }
  pDecoder->SetOption (DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

  while (1) {
    if (iBufPos >= size) {
      iEndOfStreamFlag = 1;
      pDecoder->SetOption (DECODER_OPTION_END_OF_STREAM, (void*)&iEndOfStreamFlag);
      break;
    }

    for (i = 0; i < size; i++) {
      if ((pBuf[iBufPos + i] == 0 && pBuf[iBufPos + i + 1] == 0 && pBuf[iBufPos + i + 2] == 0 && pBuf[iBufPos + i + 3] == 1
          && i > 0) || (pBuf[iBufPos + i] == 0 && pBuf[iBufPos + i + 1] == 0 && pBuf[iBufPos + i + 2] == 1 && i > 0)) {
        break;
      }
    }
    iSliceSize = i;
    if (iSliceSize < 4) {
      if (iSliceSize == 0)
        goto label_cleanup;
      iBufPos += iSliceSize;
      continue;
    }

    pDecoder->DecodeFrameNoDelay (pBuf + iBufPos, iSliceSize, pData, &sDstBufInfo);
    iBufPos += iSliceSize;
  }

label_cleanup:
  pDecoder->Uninitialize ();
  WelsDestroyDecoder (pDecoder);
}

static void RunParseOnlyPath (const uint8_t* pBuf, int32_t size) {
  int32_t i;
  int32_t iBufPos = 0;
  int iLevelSetting = (int) WELS_LOG_QUIET;
  int32_t iSliceSize;
  int32_t iParseOnly = 1;
  ISVCDecoder *pDecoder = NULL;
  SDecodingParam sDecParam;
  SParserBsInfo sParserInfo;

  memset (&sDecParam, 0, sizeof (sDecParam));
  memset (&sParserInfo, 0, sizeof (SParserBsInfo));

  sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
  // bParseOnly must be set for the DecodeParser route.
  sDecParam.bParseOnly = true;

  if (WelsCreateDecoder (&pDecoder) != 0 || pDecoder == NULL)
    return;
  if (pDecoder->Initialize (&sDecParam) != 0) {
    WelsDestroyDecoder (pDecoder);
    return;
  }
  pDecoder->SetOption (DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

  while (1) {
    if (iBufPos >= size) {
      break;
    }

    for (i = 0; i < size; i++) {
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

    // DecodeParser drives WelsDecodeBs -> ConstructAccessUnit ->
    // SyncPictureResolutionExt -> WelsRequestMem through the parse-only path.
    memset (&sParserInfo, 0, sizeof (SParserBsInfo));
    pDecoder->DecodeParser (pBuf + iBufPos, iSliceSize, &sParserInfo);
    iBufPos += iSliceSize;
  }

  // Flush with a final empty call (mirrors console-mode end-of-stream).
  memset (&sParserInfo, 0, sizeof (SParserBsInfo));
  pDecoder->DecodeParser (NULL, 0, &sParserInfo);

  pDecoder->Uninitialize ();
  WelsDestroyDecoder (pDecoder);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  if (size == 0 || size > (size_t)0x7FFFFFF0)
    return 0;

  // Same buffer construction as the reference harness: copy the input and
  // append a trailing start code so the NAL scan terminates cleanly.
  std::unique_ptr<uint8_t[]> pBuf(new uint8_t[size + 4]);
  uint8_t uiStartCode[4] = {0, 0, 0, 1};
  memcpy (pBuf.get(), data, size);
  memcpy (pBuf.get() + size, &uiStartCode[0], 4);

  const int32_t iSize = (int32_t) size;

  // Route A: the anchored, known path — keeps the PoC's byte-to-API mapping
  // exactly so the recorded seed still reaches DecreasePicBuff via
  // DecodeFrameNoDelay -> DecodeFrame2 -> WelsDecodeBs -> ConstructAccessUnit
  // -> SyncPictureResolutionExt -> WelsRequestMem.
  RunDecodePath (pBuf.get(), iSize);

  // Route B: the NEW route — the parse-only entry point (DecodeParser), a
  // public API no accepted harness calls, driving the same NAL stream into
  // the same touched region through WelsDecodeBs's parse-only branch. On the
  // fixed build (where Route A no longer crashes) the fuzzer gets to explore
  // this second route from the same mutated inputs.
  RunParseOnlyPath (pBuf.get(), iSize);

  return 0;
}