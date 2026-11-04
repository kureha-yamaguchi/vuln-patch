#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <memory>

#include "codec_def.h"
#include "codec_app_def.h"
#include "codec_api.h"
#include "read_config.h"
#include "typedefs.h"
#include "measure_time.h"

// Drive the recorded PoC bytes into the decoder EXACTLY the way the reference
// harness does (same slice splitting, same DecodeFrameNoDelay call), so the
// seed still reaches DecreasePicBuff. THEN open a second, distinct route into
// the same region: a parse-only decoder instance driven through DecodeParser,
// which reaches WelsDecodeBs -> ConstructAccessUnit -> SyncPictureResolutionExt
// -> WelsRequestMem along the bParseOnly==true path that no accepted harness
// has walked.

static void RunDecodeRoute (const uint8_t* data, size_t size) {
  int32_t i;
  int32_t iBufPos = 0;
  int32_t iEndOfStreamFlag;
  int iLevelSetting = (int) WELS_LOG_QUIET;
  int32_t iSliceSize;
  ISVCDecoder *pDecoder = NULL;
  SDecodingParam sDecParam;
  memset (&sDecParam, 0, sizeof (sDecParam));
  SBufferInfo sDstBufInfo;

  std::unique_ptr<uint8_t[]> pBuf (new uint8_t[size + 4]);
  uint8_t* pData[3] = {NULL};
  uint8_t uiStartCode[4] = {0, 0, 0, 1};

  memcpy (pBuf.get(), data, size);
  memcpy (pBuf.get() + size, &uiStartCode[0], 4);
  memset (&sDstBufInfo, 0, sizeof (SBufferInfo));

  sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;

  if (WelsCreateDecoder (&pDecoder) != 0 || pDecoder == NULL)
    return;
  pDecoder->Initialize (&sDecParam);
  pDecoder->SetOption (DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

  while (1) {
    if (iBufPos >= (int32_t) size) {
      iEndOfStreamFlag = 1;
      if (iEndOfStreamFlag)
        pDecoder->SetOption (DECODER_OPTION_END_OF_STREAM, (void*)&iEndOfStreamFlag);
      break;
    }

    for (i = 0; i < (int32_t) size; i++) {
      if ((pBuf[iBufPos + i] == 0 && pBuf[iBufPos + i + 1] == 0 && pBuf[iBufPos + i + 2] == 0 && pBuf[iBufPos + i + 3] == 1
          && i > 0) || (pBuf[iBufPos + i] == 0 && pBuf[iBufPos + i + 1] == 0 && pBuf[iBufPos + i + 2] == 1 && i > 0)) {
        break;
      }
    }
    iSliceSize = i;
    if (iSliceSize < 4) {
      if (iSliceSize == 0) {
        break;
      }
      iBufPos += iSliceSize;
      continue;
    }

    pDecoder->DecodeFrameNoDelay (pBuf.get() + iBufPos, iSliceSize, pData, &sDstBufInfo);
    iBufPos += iSliceSize;
  }

  pDecoder->Uninitialize ();
  WelsDestroyDecoder (pDecoder);
}

// Second route: parse-only decoder. bParseOnly==true changes the memory
// management path inside WelsDecodeBs / WelsRequestMem (pSavedData buffer,
// different realloc logic), exercising the same DecreasePicBuff region from
// a sibling entry point (DecodeParser) that no accepted harness drives.
static void RunParserRoute (const uint8_t* data, size_t size) {
  int32_t i;
  int32_t iBufPos = 0;
  int32_t iSliceSize;
  int iLevelSetting = (int) WELS_LOG_QUIET;
  ISVCDecoder *pDecoder = NULL;
  SDecodingParam sDecParam;
  memset (&sDecParam, 0, sizeof (sDecParam));

  std::unique_ptr<uint8_t[]> pBuf (new uint8_t[size + 4]);
  uint8_t uiStartCode[4] = {0, 0, 0, 1};
  memcpy (pBuf.get(), data, size);
  memcpy (pBuf.get() + size, &uiStartCode[0], 4);

  sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
  sDecParam.bParseOnly = true;

  if (WelsCreateDecoder (&pDecoder) != 0 || pDecoder == NULL)
    return;
  pDecoder->Initialize (&sDecParam);
  pDecoder->SetOption (DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

  SParserBsInfo sParserInfo;
  memset (&sParserInfo, 0, sizeof (sParserInfo));

  while (1) {
    if (iBufPos >= (int32_t) size) {
      int32_t iEnd = 1;
      pDecoder->SetOption (DECODER_OPTION_END_OF_STREAM, (void*)&iEnd);
      // final flush through parser
      memset (&sParserInfo, 0, sizeof (sParserInfo));
      pDecoder->DecodeParser (NULL, 0, &sParserInfo);
      break;
    }

    for (i = 0; i < (int32_t) size; i++) {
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

    memset (&sParserInfo, 0, sizeof (sParserInfo));
    pDecoder->DecodeParser (pBuf.get() + iBufPos, iSliceSize, &sParserInfo);
    iBufPos += iSliceSize;
  }

  pDecoder->Uninitialize ();
  WelsDestroyDecoder (pDecoder);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  if (size == 0)
    return 0;
  if (size > (1u << 20))
    return 0;

  // Route A (anchor): identical byte-to-API mapping as the reference harness.
  // Keeps the recorded PoC valid; this reaches DecreasePicBuff on the vuln build.
  RunDecodeRoute (data, size);

  // Route B (new): parse-only path through DecodeParser into the same region.
  // Driven by the same fuzzed bytes, so mutations explore the parse-only
  // DPB-realloc logic that the display-decode route never touches.
  RunParserRoute (data, size);

  return 0;
}