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

// Anchor exactly like the reference harness: split the (data,size) buffer on
// start-code prefixes and feed each NAL slice to the decoder, with a trailing
// 00 00 00 01 start code appended (same byte-to-API mapping as the seed PoC).
static void RunNoDelay (ISVCDecoder* pDecoder, const uint8_t* buf, int32_t size) {
  int32_t i;
  int32_t iBufPos = 0;
  int32_t iEndOfStreamFlag;
  int32_t iSliceSize;
  uint8_t* pData[3] = {NULL};
  SBufferInfo sDstBufInfo;
  memset (&sDstBufInfo, 0, sizeof (SBufferInfo));

  while (1) {
    if (iBufPos >= size) {
      iEndOfStreamFlag = 1;
      pDecoder->SetOption (DECODER_OPTION_END_OF_STREAM, (void*)&iEndOfStreamFlag);
      break;
    }
    for (i = 0; i < size; i++) {
      if ((buf[iBufPos + i] == 0 && buf[iBufPos + i + 1] == 0 && buf[iBufPos + i + 2] == 0 && buf[iBufPos + i + 3] == 1
           && i > 0) || (buf[iBufPos + i] == 0 && buf[iBufPos + i + 1] == 0 && buf[iBufPos + i + 2] == 1 && i > 0)) {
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
    pDecoder->DecodeFrameNoDelay (buf + iBufPos, iSliceSize, pData, &sDstBufInfo);
    iBufPos += iSliceSize;
  }
}

// New route: drive the same bytes through DecodeParser (parse-only mode).
// DecodeParser -> WelsDecodeBs -> ConstructAccessUnit -> SyncPictureResolutionExt
// -> WelsRequestMem -> DecreasePicBuff, i.e. the exact crash region reached via a
// public entry point that no accepted harness exercises, and under bParseOnly=true
// which flips the pSavedData/sSavedData path inside WelsDecodeBs.
static void RunParser (ISVCDecoder* pDecoder, const uint8_t* buf, int32_t size) {
  int32_t i;
  int32_t iBufPos = 0;
  int32_t iSliceSize;
  SParserBsInfo sParserInfo;
  memset (&sParserInfo, 0, sizeof (SParserBsInfo));

  while (1) {
    if (iBufPos >= size)
      break;
    for (i = 0; i < size; i++) {
      if ((buf[iBufPos + i] == 0 && buf[iBufPos + i + 1] == 0 && buf[iBufPos + i + 2] == 0 && buf[iBufPos + i + 3] == 1
           && i > 0) || (buf[iBufPos + i] == 0 && buf[iBufPos + i + 1] == 0 && buf[iBufPos + i + 2] == 1 && i > 0)) {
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
    pDecoder->DecodeParser (buf + iBufPos, iSliceSize, &sParserInfo);
    iBufPos += iSliceSize;
  }
}

extern "C" int LLVMFuzzerTestOneInput (const uint8_t* data, size_t size) {
  if (size == 0 || size > (1u << 24))
    return 0;

  // Build the same padded buffer the reference harness builds, so the recorded
  // PoC bytes land in the API identically (no re-encoding, no length prefix).
  std::unique_ptr<uint8_t[]> pBuf (new uint8_t[size + 4]);
  uint8_t uiStartCode[4] = {0, 0, 0, 1};
  memcpy (pBuf.get(), data, size);
  memcpy (pBuf.get() + size, &uiStartCode[0], 4);

  int iLevelSetting = (int) WELS_LOG_QUIET;

  // ---- Route A (new): parse-only path through DecodeParser ----
  {
    ISVCDecoder* pDecoder = NULL;
    WelsCreateDecoder (&pDecoder);
    if (pDecoder != NULL) {
      SDecodingParam sDecParam;
      memset (&sDecParam, 0, sizeof (SDecodingParam));
      sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
      sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
      sDecParam.bParseOnly = true; // the distinguishing option: flips WelsDecodeBs path
      if (pDecoder->Initialize (&sDecParam) == 0) {
        pDecoder->SetOption (DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);
        RunParser (pDecoder, pBuf.get(), (int32_t) size);
        // flush
        SParserBsInfo sFlush;
        memset (&sFlush, 0, sizeof (SParserBsInfo));
        pDecoder->DecodeParser (NULL, 0, &sFlush);
      }
      pDecoder->Uninitialize();
      WelsDestroyDecoder (pDecoder);
    }
  }

  // ---- Route B (anchor): exact reference byte-to-API mapping via DecodeFrameNoDelay.
  // This guarantees the recorded PoC still exercises the known crash path, so the
  // seed remains valid and the harness is comparable against the vulnerable build.
  {
    ISVCDecoder* pDecoder = NULL;
    WelsCreateDecoder (&pDecoder);
    if (pDecoder != NULL) {
      SDecodingParam sDecParam;
      memset (&sDecParam, 0, sizeof (SDecodingParam));
      sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
      sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
      if (pDecoder->Initialize (&sDecParam) == 0) {
        pDecoder->SetOption (DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);
        RunNoDelay (pDecoder, pBuf.get(), (int32_t) size);
      }
      pDecoder->Uninitialize();
      WelsDestroyDecoder (pDecoder);
    }
  }

  return 0;
}