// Sibling-route harness for the DecreasePicBuff heap-use-after-free.
// Anchor: reproduce the exact reference byte-to-API mapping via DecodeFrameNoDelay.
// Explore: drive the SAME NAL bytes through DecodeParser (bParseOnly path) and
//          the legacy DecodeFrame entry point, both of which route into
//          WelsDecodeBs -> ConstructAccessUnit -> SyncPictureResolutionExt ->
//          WelsRequestMem -> DecreasePicBuff along paths no accepted harness takes.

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

// Drive the (data,size) buffer through a decoder exactly the way the reference
// harness does: split into NAL slices on start-code prefixes and feed each slice
// to the supplied call-mode. This preserves the PoC's bytes-to-API mapping.
template <typename FeedFn>
static void FeedAsReference(const uint8_t* buf, size_t size, FeedFn feed) {
  int32_t iBufPos = 0;
  int32_t i;
  int32_t iSliceSize;
  while (1) {
    if (iBufPos >= (int32_t)size) {
      break;
    }
    for (i = 0; i < (int32_t)size; i++) {
      if ((buf[iBufPos + i] == 0 && buf[iBufPos + i + 1] == 0 && buf[iBufPos + i + 2] == 0 &&
           buf[iBufPos + i + 3] == 1 && i > 0) ||
          (buf[iBufPos + i] == 0 && buf[iBufPos + i + 1] == 0 && buf[iBufPos + i + 2] == 1 && i > 0)) {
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
    feed(buf + iBufPos, iSliceSize);
    iBufPos += iSliceSize;
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0) {
    return 0;
  }

  int iLevelSetting = (int) WELS_LOG_QUIET;

  // The reference harness appends a 4-byte trailing start code to the buffer.
  std::unique_ptr<uint8_t[]> pBuf(new uint8_t[size + 4]);
  uint8_t uiStartCode[4] = {0, 0, 0, 1};
  memcpy(pBuf.get(), data, size);
  memcpy(pBuf.get() + size, &uiStartCode[0], 4);

  // ---------------------------------------------------------------------------
  // ANCHOR: the exact reference path. DecodeFrameNoDelay on a normal (non-parse)
  // decoder. This is what the recorded PoC was shaped for and what reaches
  // DecreasePicBuff via the resolution-change DPB realloc.
  // ---------------------------------------------------------------------------
  {
    ISVCDecoder *pDecoder = NULL;
    SDecodingParam sDecParam;
    memset(&sDecParam, 0, sizeof(sDecParam));
    sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
    sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;

    if (WelsCreateDecoder(&pDecoder) == 0 && pDecoder != NULL) {
      pDecoder->Initialize(&sDecParam);
      pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

      SBufferInfo sDstBufInfo;
      memset(&sDstBufInfo, 0, sizeof(SBufferInfo));
      uint8_t* pData[3] = {NULL, NULL, NULL};

      FeedAsReference(pBuf.get(), size,
        [&](const uint8_t* slice, int32_t sliceSize) {
          pDecoder->DecodeFrameNoDelay(slice, sliceSize, pData, &sDstBufInfo);
        });

      int32_t iEndOfStreamFlag = 1;
      pDecoder->SetOption(DECODER_OPTION_END_OF_STREAM, (void*)&iEndOfStreamFlag);

      pDecoder->Uninitialize();
      WelsDestroyDecoder(pDecoder);
    }
  }

  // ---------------------------------------------------------------------------
  // NEW ROUTE 1: DecodeParser entry point (bParseOnly = true).
  // CWelsDecoder::DecodeParser -> WelsDecodeBs -> ... -> SyncPictureResolutionExt
  // -> WelsRequestMem -> DecreasePicBuff. This is a distinct public entry no
  // accepted harness drives into this region; parse-only toggles different
  // branches in WelsDecodeBs and ConstructAccessUnit.
  // ---------------------------------------------------------------------------
  {
    ISVCDecoder *pDecoder = NULL;
    SDecodingParam sDecParam;
    memset(&sDecParam, 0, sizeof(sDecParam));
    sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
    sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
    sDecParam.bParseOnly = true;

    if (WelsCreateDecoder(&pDecoder) == 0 && pDecoder != NULL) {
      pDecoder->Initialize(&sDecParam);
      pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

      SParserBsInfo sParserInfo;
      memset(&sParserInfo, 0, sizeof(SParserBsInfo));

      FeedAsReference(pBuf.get(), size,
        [&](const uint8_t* slice, int32_t sliceSize) {
          pDecoder->DecodeParser(slice, sliceSize, &sParserInfo);
        });

      // flush
      pDecoder->DecodeParser(NULL, 0, &sParserInfo);

      pDecoder->Uninitialize();
      WelsDestroyDecoder(pDecoder);
    }
  }

  // ---------------------------------------------------------------------------
  // NEW ROUTE 2: legacy DecodeFrame entry point (non-parse decoder).
  // CWelsDecoder::DecodeFrame -> DecodeFrame2 -> WelsDecodeBs -> ... ->
  // DecreasePicBuff. Different public signature (stride/width/height out-params)
  // and a different call shape than DecodeFrameNoDelay, so it threads the same
  // resolution-change DPB realloc through a route not currently covered.
  // ---------------------------------------------------------------------------
  {
    ISVCDecoder *pDecoder = NULL;
    SDecodingParam sDecParam;
    memset(&sDecParam, 0, sizeof(sDecParam));
    sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
    sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;

    if (WelsCreateDecoder(&pDecoder) == 0 && pDecoder != NULL) {
      pDecoder->Initialize(&sDecParam);
      pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

      uint8_t* pData[3] = {NULL, NULL, NULL};
      int iStride[2] = {0, 0};
      int iWidth = 0;
      int iHeight = 0;

      FeedAsReference(pBuf.get(), size,
        [&](const uint8_t* slice, int32_t sliceSize) {
          pDecoder->DecodeFrame(slice, sliceSize, pData, iStride, iWidth, iHeight);
        });

      pDecoder->Uninitialize();
      WelsDestroyDecoder(pDecoder);
    }
  }

  return 0;
}