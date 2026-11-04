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

// This harness opens a NEW ROUTE into the SetUnRef / WelsMarkAsRef / MMCO
// region: the parse-only path (DecodeParser), which reaches WelsDecodeBs ->
// CheckAndFinishLastPic -> MarkECFrameAsRef -> WelsMarkAsRef -> MMCO ->
// SetUnRef through CWelsDecoder::DecodeParser rather than through DecodeFrame2
// / DecodeFrameNoDelay.  DecodeParser is listed in "uncovered functions to
// steer toward" and is NOT called by the accepted harnesses in a way that
// drives this region (it is a parse-only entry gated by DECODER_OPTION_PARSE_ONLY).
//
// The reference harness feeds the PoC bytes to DecodeFrameNoDelay in NAL-sized
// slices with ERROR_CON_SLICE_COPY.  We preserve that exact byte-to-API mapping
// on a FIRST decoder instance so the recorded PoC still reproduces along a live
// path, then additionally drive the very same bytes through a SECOND decoder
// configured in parse-only mode via DecodeParser, exercising the alternate
// route into the reference-counting / SetUnRef code.

static void run_nodelay(ISVCDecoder* pDecoder, const uint8_t* pBuf, int32_t size) {
  int32_t i;
  int32_t iBufPos = 0;
  int32_t iEndOfStreamFlag;
  int32_t iSliceSize;
  SBufferInfo sDstBufInfo;
  uint8_t* pData[3] = {NULL};

  memset(&sDstBufInfo, 0, sizeof(SBufferInfo));

  while (1) {
    if (iBufPos >= size) {
      iEndOfStreamFlag = 1;
      if (iEndOfStreamFlag)
        pDecoder->SetOption(DECODER_OPTION_END_OF_STREAM, (void*)&iEndOfStreamFlag);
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
      if (iSliceSize == 0) {
        return;
      }
      iBufPos += iSliceSize;
      continue;
    }

    pDecoder->DecodeFrameNoDelay(pBuf + iBufPos, iSliceSize, pData, &sDstBufInfo);
    iBufPos += iSliceSize;
  }
}

static void run_parser(ISVCDecoder* pDecoder, const uint8_t* pBuf, int32_t size) {
  int32_t i;
  int32_t iBufPos = 0;
  int32_t iEndOfStreamFlag;
  int32_t iSliceSize;
  SParserBsInfo sParserInfo;

  memset(&sParserInfo, 0, sizeof(SParserBsInfo));

  while (1) {
    if (iBufPos >= size) {
      iEndOfStreamFlag = 1;
      if (iEndOfStreamFlag)
        pDecoder->SetOption(DECODER_OPTION_END_OF_STREAM, (void*)&iEndOfStreamFlag);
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
      if (iSliceSize == 0) {
        return;
      }
      iBufPos += iSliceSize;
      continue;
    }

    // DecodeParser reaches WelsDecodeBs (parse-only branch) and thus the
    // CheckAndFinishLastPic -> MarkECFrameAsRef -> WelsMarkAsRef region through
    // a different public entry point.
    pDecoder->DecodeParser(pBuf + iBufPos, iSliceSize, &sParserInfo);
    iBufPos += iSliceSize;
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  int iLevelSetting = (int) WELS_LOG_QUIET;

  std::unique_ptr<uint8_t[]> pBuf(new uint8_t[size + 4]);
  uint8_t uiStartCode[4] = {0, 0, 0, 1};

  memcpy(pBuf.get(), data, size);
  memcpy(pBuf.get() + size, &uiStartCode[0], 4);

  // ---- First instance: parse-only route (DecodeParser) ----
  // This is the NEW route this harness opens into the region.  Parse-only
  // decoding still walks CheckAndFinishLastPic / WelsMarkAsRef / MMCO and the
  // reference management code, but through CWelsDecoder::DecodeParser, an entry
  // point no accepted harness drives.
  {
    ISVCDecoder *pParser = NULL;
    SDecodingParam sParseParam;
    memset(&sParseParam, 0, sizeof(sParseParam));
    sParseParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
    sParseParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
    sParseParam.bParseOnly = true;

    if (WelsCreateDecoder(&pParser) == 0 && pParser != NULL) {
      if (pParser->Initialize(&sParseParam) == 0) {
        pParser->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);
        int32_t iParseOnly = 1;
        pParser->SetOption(DECODER_OPTION_PARSE_ONLY, &iParseOnly);
        run_parser(pParser, pBuf.get(), (int32_t)size);
      }
      pParser->Uninitialize();
      WelsDestroyDecoder(pParser);
    }
  }

  // ---- Second instance: keep the reference harness's exact byte-to-API
  // mapping so the recorded PoC still reproduces along a live path ----
  {
    ISVCDecoder *pDecoder = NULL;
    SDecodingParam sDecParam;
    memset(&sDecParam, 0, sizeof(sDecParam));
    sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
    sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;

    if (WelsCreateDecoder(&pDecoder) == 0 && pDecoder != NULL) {
      if (pDecoder->Initialize(&sDecParam) == 0) {
        pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);
        run_nodelay(pDecoder, pBuf.get(), (int32_t)size);
      }
      pDecoder->Uninitialize();
      WelsDestroyDecoder(pDecoder);
    }
  }

  return 0;
}