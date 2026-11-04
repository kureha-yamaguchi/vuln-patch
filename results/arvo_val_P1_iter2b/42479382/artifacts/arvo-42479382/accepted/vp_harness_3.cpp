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

// Split the (start-code terminated) buffer into NAL-sized chunks exactly the
// way the reference harness does, invoking `fn` on every chunk.
template <typename Fn>
static void ForEachChunk(const uint8_t* pBuf, size_t size, Fn fn) {
  size_t iBufPos = 0;
  while (iBufPos < size) {
    size_t i;
    size_t avail = size + 4 - iBufPos;  // bytes readable from iBufPos
    for (i = 0; i < size; i++) {
      if (i + 3 >= avail) break;
      const uint8_t* p = pBuf + iBufPos + i;
      if (i > 0 && ((p[0] == 0 && p[1] == 0 && p[2] == 0 && p[3] == 1) ||
                    (p[0] == 0 && p[1] == 0 && p[2] == 1))) {
        break;
      }
    }
    size_t iSliceSize = i;
    if (iSliceSize < 4) {
      if (iSliceSize == 0) return;
      iBufPos += iSliceSize;
      continue;
    }
    fn(pBuf + iBufPos, (int)iSliceSize);
    iBufPos += iSliceSize;
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size == 0) return 0;
  int iLevelSetting = (int)WELS_LOG_QUIET;
  std::unique_ptr<uint8_t[]> pBuf(new uint8_t[size + 4]);
  uint8_t uiStartCode[4] = {0, 0, 0, 1};
  memcpy(pBuf.get(), data, size);
  memcpy(pBuf.get() + size, &uiStartCode[0], 4);

  // ---- Route 1: parse-only decoder driven through DecodeParser ----
  {
    ISVCDecoder* pParser = NULL;
    SDecodingParam sParseParam;
    memset(&sParseParam, 0, sizeof(sParseParam));
    sParseParam.bParseOnly = true;
    sParseParam.eEcActiveIdc = ERROR_CON_DISABLE;
    sParseParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
    if (WelsCreateDecoder(&pParser) == 0 && pParser != NULL) {
      if (pParser->Initialize(&sParseParam) == 0) {
        pParser->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);
        ForEachChunk(pBuf.get(), size, [&](const uint8_t* p, int len) {
          SParserBsInfo sParserInfo;
          memset(&sParserInfo, 0, sizeof(sParserInfo));
          pParser->DecodeParser(p, len, &sParserInfo);
        });
        int iEos = 1;
        pParser->SetOption(DECODER_OPTION_END_OF_STREAM, (void*)&iEos);
        SParserBsInfo sFlush;
        memset(&sFlush, 0, sizeof(sFlush));
        pParser->DecodeParser(NULL, 0, &sFlush);
        pParser->Uninitialize();
      }
      WelsDestroyDecoder(pParser);
    }
  }

  // ---- Route 2 (anchor): full decode with error concealment ----
  {
    ISVCDecoder* pDecoder = NULL;
    SDecodingParam sDecParam;
    memset(&sDecParam, 0, sizeof(sDecParam));
    SBufferInfo sDstBufInfo;
    memset(&sDstBufInfo, 0, sizeof(SBufferInfo));
    uint8_t* pData[3] = {NULL};
    sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
    sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
    if (WelsCreateDecoder(&pDecoder) != 0 || pDecoder == NULL) return 0;
    pDecoder->Initialize(&sDecParam);
    pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

    ForEachChunk(pBuf.get(), size, [&](const uint8_t* p, int len) {
      pDecoder->DecodeFrameNoDelay(p, len, pData, &sDstBufInfo);
    });
    int iEndOfStreamFlag = 1;
    pDecoder->SetOption(DECODER_OPTION_END_OF_STREAM, (void*)&iEndOfStreamFlag);

    pDecoder->Uninitialize();
    WelsDestroyDecoder(pDecoder);
  }
  return 0;
}