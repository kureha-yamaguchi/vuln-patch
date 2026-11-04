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

// Slice the Annex-B stream exactly like the reference harness (start-code
// boundaries, no re-encoding) and feed each NAL to the chosen API.
static void SliceAndFeed(ISVCDecoder* pDecoder, bool bParseOnly,
                         const uint8_t* pBuf, int32_t size) {
  int32_t iBufPos = 0;
  uint8_t* pData[3] = {NULL, NULL, NULL};
  SBufferInfo sDstBufInfo;
  SParserBsInfo sParserInfo;

  while (true) {
    if (iBufPos >= size) {
      int32_t iEndOfStreamFlag = 1;
      pDecoder->SetOption(DECODER_OPTION_END_OF_STREAM, (void*)&iEndOfStreamFlag);
      break;
    }

    int32_t i;
    for (i = 0; i < size; i++) {
      if ((iBufPos + i + 3 < size + 4) &&
          ((pBuf[iBufPos + i] == 0 && pBuf[iBufPos + i + 1] == 0 &&
            pBuf[iBufPos + i + 2] == 0 && pBuf[iBufPos + i + 3] == 1 && i > 0) ||
           (pBuf[iBufPos + i] == 0 && pBuf[iBufPos + i + 1] == 0 &&
            pBuf[iBufPos + i + 2] == 1 && i > 0))) {
        break;
      }
    }
    int32_t iSliceSize = i;
    if (iSliceSize < 4) {
      if (iSliceSize == 0) break;
      iBufPos += iSliceSize;
      continue;
    }

    if (bParseOnly) {
      memset(&sParserInfo, 0, sizeof(sParserInfo));
      pDecoder->DecodeParser(pBuf + iBufPos, iSliceSize, &sParserInfo);
    } else {
      memset(&sDstBufInfo, 0, sizeof(SBufferInfo));
      pDecoder->DecodeFrameNoDelay(pBuf + iBufPos, iSliceSize, pData, &sDstBufInfo);
    }
    iBufPos += iSliceSize;
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 8) return 0;
  if (size > (1u << 20)) return 0;

  int iLevelSetting = (int) WELS_LOG_QUIET;

  // Copy the input plus a trailing start code, exactly like the reference
  // harness: keeps the recorded PoC a valid seed (same bytes-to-API mapping).
  std::unique_ptr<uint8_t[]> pBuf(new uint8_t[size + 4]);
  memcpy(pBuf.get(), data, size);
  uint8_t uiStartCode[4] = {0, 0, 0, 1};
  memcpy(pBuf.get() + size, &uiStartCode[0], 4);
  int32_t iTotal = (int32_t)size;

  // -------- Route A: parse-only entry (DecodeParser / bParseOnly=true) -------
  // This is the NOT-YET-EXERCISED public route into WelsDecodeBs ->
  // CheckAndFinishLastPic -> MarkECFrameAsRef -> WelsMarkAsRef -> MMCO ->
  // WelsResetRefPic (MMCO_RESET / IDR after a resolution change). Error
  // concealment stays active so the EC marking path is driven.
  {
    ISVCDecoder *pDecoder = NULL;
    WelsCreateDecoder(&pDecoder);
    if (pDecoder != NULL) {
      SDecodingParam sDecParam;
      memset(&sDecParam, 0, sizeof(sDecParam));
      sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
      sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
      sDecParam.bParseOnly = true; // <-- distinct mode, new route

      if (pDecoder->Initialize(&sDecParam) == 0) {
        pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);
        SliceAndFeed(pDecoder, /*bParseOnly=*/true, pBuf.get(), iTotal);
      }
      pDecoder->Uninitialize();
      WelsDestroyDecoder(pDecoder);
    }
  }

  // -------- Route B: normal decode path, same bytes ------------------------
  // Drives the same stream (SPS res-A + IDR + P, SPS res-B + P with MMCO/IDR)
  // through DecodeFrameNoDelay so a resolution change can reallocate the DPB
  // while reference-list entries are reset via WelsResetRefPic / SlidingWindow.
  {
    ISVCDecoder *pDecoder = NULL;
    WelsCreateDecoder(&pDecoder);
    if (pDecoder != NULL) {
      SDecodingParam sDecParam;
      memset(&sDecParam, 0, sizeof(sDecParam));
      sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
      sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
      sDecParam.bParseOnly = false;

      if (pDecoder->Initialize(&sDecParam) == 0) {
        pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);
        SliceAndFeed(pDecoder, /*bParseOnly=*/false, pBuf.get(), iTotal);
      }
      pDecoder->Uninitialize();
      WelsDestroyDecoder(pDecoder);
    }
  }

  return 0;
}