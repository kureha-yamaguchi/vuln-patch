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

// Splits the buffer (data + appended 00 00 00 01) into NAL-sized chunks using
// exactly the same rule as the reference harness, and calls cb on each chunk.
template <typename F>
static void ForEachChunk(const uint8_t* pBuf, size_t size, F cb) {
  size_t iBufPos = 0;
  while (iBufPos < size) {
    size_t i;
    for (i = 0; i < size; i++) {
      if ((pBuf[iBufPos + i] == 0 && pBuf[iBufPos + i + 1] == 0 &&
           pBuf[iBufPos + i + 2] == 0 && pBuf[iBufPos + i + 3] == 1 && i > 0) ||
          (pBuf[iBufPos + i] == 0 && pBuf[iBufPos + i + 1] == 0 &&
           pBuf[iBufPos + i + 2] == 1 && i > 0)) {
        break;
      }
    }
    size_t iSliceSize = i;
    if (iSliceSize < 4) {
      if (iSliceSize == 0) return;
      iBufPos += iSliceSize;
      continue;
    }
    cb(pBuf + iBufPos, (int)iSliceSize);
    iBufPos += iSliceSize;
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size == 0) return 0;
  int iLevelSetting = (int)WELS_LOG_QUIET;
  uint8_t uiStartCode[4] = {0, 0, 0, 1};

  // Extra padding so the chunk scanner never reads beyond the allocation.
  std::unique_ptr<uint8_t[]> pBuf(new uint8_t[size + 8]);
  memcpy(pBuf.get(), data, size);
  memcpy(pBuf.get() + size, &uiStartCode[0], 4);
  memset(pBuf.get() + size + 4, 0, 4);

  // ---- Route 1: parse-only mode via DecodeParser (WelsDecodeBs with bParseOnly) ----
  {
    ISVCDecoder* pParser = NULL;
    if (WelsCreateDecoder(&pParser) == 0 && pParser) {
      SDecodingParam sParam;
      memset(&sParam, 0, sizeof(sParam));
      sParam.bParseOnly = true;
      sParam.eEcActiveIdc = ERROR_CON_DISABLE;
      sParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
      if (pParser->Initialize(&sParam) == 0) {
        pParser->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);
        ForEachChunk(pBuf.get(), size, [&](const uint8_t* p, int len) {
          SParserBsInfo sParserInfo;
          memset(&sParserInfo, 0, sizeof(sParserInfo));
          pParser->DecodeParser(p, len, &sParserInfo);
        });
        SParserBsInfo sParserInfo;
        memset(&sParserInfo, 0, sizeof(sParserInfo));
        pParser->DecodeParser(NULL, 0, &sParserInfo);
        pParser->Uninitialize();
      }
      WelsDestroyDecoder(pParser);
    }
  }

  // ---- Route 2: legacy DecodeFrame API with EC slice copy (reaches MarkECFrameAsRef) ----
  {
    ISVCDecoder* pDecoder = NULL;
    if (WelsCreateDecoder(&pDecoder) != 0 || !pDecoder) return 0;
    SDecodingParam sDecParam;
    memset(&sDecParam, 0, sizeof(sDecParam));
    sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
    sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
    pDecoder->Initialize(&sDecParam);
    pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

    ForEachChunk(pBuf.get(), size, [&](const uint8_t* p, int len) {
      uint8_t* pData[3] = {NULL, NULL, NULL};
      int iStride[2] = {0, 0};
      int iWidth = 0, iHeight = 0;
      // Legacy entry point (DecodeFrame -> DecodeFrame2 -> WelsDecodeBs)
      pDecoder->DecodeFrame(p, len, pData, iStride, iWidth, iHeight);
      // Immediate flush, matching the no-delay semantics the PoC was shaped for
      SBufferInfo sDstBufInfo;
      memset(&sDstBufInfo, 0, sizeof(sDstBufInfo));
      pData[0] = pData[1] = pData[2] = NULL;
      pDecoder->DecodeFrame2(NULL, 0, pData, &sDstBufInfo);
    });

    int iEndOfStreamFlag = 1;
    pDecoder->SetOption(DECODER_OPTION_END_OF_STREAM, (void*)&iEndOfStreamFlag);
    pDecoder->Uninitialize();
    WelsDestroyDecoder(pDecoder);
  }
  return 0;
}