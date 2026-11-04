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

// H5/H6 route: drive the parse-only public entry (DecodeParser), which is the
// OTHER caller of WelsDecodeBs -> ConstructAccessUnit -> SyncPictureResolutionExt
// -> WelsRequestMem -> DecreasePicBuff. The parse-only path sets pParam->bParseOnly
// and reaches the same DPB shrink/free logic that the recorded PoC exercises, but
// through a public entry point not covered by the reference harness. We feed the
// fuzz bytes (which, seeded with the PoC, already contain multiple SPS/IDR access
// units with changing num_ref_frames) directly, preserving the bytes-to-API
// mapping, then also drive the no-delay decode path to keep the anchor reachable.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;
  // Cap to keep per-input work bounded and the fuzzer fast.
  if (size > (1u << 20))
    size = (1u << 20);

  int iLevelSetting = (int) WELS_LOG_QUIET;

  // ---- Pass 1: parse-only public entry (DecodeParser) ----
  // This is a distinct route into WelsDecodeBs/ConstructAccessUnit that the
  // reference harness never takes. bParseOnly=true must be set at Initialize.
  {
    ISVCDecoder *pParser = NULL;
    if (WelsCreateDecoder(&pParser) == 0 && pParser != NULL) {
      SDecodingParam sParseParam;
      memset(&sParseParam, 0, sizeof(sParseParam));
      sParseParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
      sParseParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
      sParseParam.bParseOnly = true;

      if (pParser->Initialize(&sParseParam) == 0) {
        pParser->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

        // Build an annexB container: ensure trailing start code so the last NAL
        // is flushed, same shaping the reference harness uses.
        std::unique_ptr<uint8_t[]> pBuf(new uint8_t[size + 4]);
        memcpy(pBuf.get(), data, size);
        uint8_t uiStartCode[4] = {0, 0, 0, 1};
        memcpy(pBuf.get() + size, &uiStartCode[0], 4);

        SParserBsInfo sParserInfo;
        memset(&sParserInfo, 0, sizeof(sParserInfo));

        // Walk NAL-by-NAL (like the reference harness) feeding each access unit
        // into the parse-only path so multiple SPS/IDR units with differing
        // num_ref_frames drive the Decrease/Increase branch selection.
        int32_t iBufPos = 0;
        int32_t total = (int32_t)size;
        while (iBufPos < total) {
          int32_t i;
          for (i = 0; i < total; i++) {
            if (((pBuf[iBufPos + i] == 0 && pBuf[iBufPos + i + 1] == 0 &&
                  pBuf[iBufPos + i + 2] == 0 && pBuf[iBufPos + i + 3] == 1 && i > 0)) ||
                ((pBuf[iBufPos + i] == 0 && pBuf[iBufPos + i + 1] == 0 &&
                  pBuf[iBufPos + i + 2] == 1 && i > 0))) {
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
          memset(&sParserInfo, 0, sizeof(sParserInfo));
          pParser->DecodeParser(pBuf.get() + iBufPos, iSliceSize, &sParserInfo);
          iBufPos += iSliceSize;
        }
        // Flush: parse-only end-of-stream re-entry through the same DPB logic.
        memset(&sParserInfo, 0, sizeof(sParserInfo));
        pParser->DecodeParser(NULL, 0, &sParserInfo);

        pParser->Uninitialize();
      }
      WelsDestroyDecoder(pParser);
    }
  }

  // ---- Pass 2: no-delay decode entry (anchor) ----
  // Keep the recorded crash site reachable: drive the same bytes through
  // DecodeFrameNoDelay, whose internal second DecodeFrame2(NULL,0) exercises the
  // flush path into ConstructAccessUnit/SyncPictureResolutionExt/DecreasePicBuff.
  {
    ISVCDecoder *pDecoder = NULL;
    if (WelsCreateDecoder(&pDecoder) == 0 && pDecoder != NULL) {
      SDecodingParam sDecParam;
      memset(&sDecParam, 0, sizeof(sDecParam));
      sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
      sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;

      if (pDecoder->Initialize(&sDecParam) == 0) {
        pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

        std::unique_ptr<uint8_t[]> pBuf(new uint8_t[size + 4]);
        memcpy(pBuf.get(), data, size);
        uint8_t uiStartCode[4] = {0, 0, 0, 1};
        memcpy(pBuf.get() + size, &uiStartCode[0], 4);

        SBufferInfo sDstBufInfo;
        memset(&sDstBufInfo, 0, sizeof(sDstBufInfo));
        uint8_t* pData[3] = {NULL, NULL, NULL};

        int32_t iBufPos = 0;
        int32_t total = (int32_t)size;
        while (iBufPos < total) {
          int32_t i;
          for (i = 0; i < total; i++) {
            if (((pBuf[iBufPos + i] == 0 && pBuf[iBufPos + i + 1] == 0 &&
                  pBuf[iBufPos + i + 2] == 0 && pBuf[iBufPos + i + 3] == 1 && i > 0)) ||
                ((pBuf[iBufPos + i] == 0 && pBuf[iBufPos + i + 1] == 0 &&
                  pBuf[iBufPos + i + 2] == 1 && i > 0))) {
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
          memset(&sDstBufInfo, 0, sizeof(sDstBufInfo));
          pData[0] = pData[1] = pData[2] = NULL;
          pDecoder->DecodeFrameNoDelay(pBuf.get() + iBufPos, iSliceSize, pData, &sDstBufInfo);
          iBufPos += iSliceSize;
        }

        // Explicit end-of-stream flush re-entry.
        int32_t iEndOfStreamFlag = 1;
        pDecoder->SetOption(DECODER_OPTION_END_OF_STREAM, (void*)&iEndOfStreamFlag);
        memset(&sDstBufInfo, 0, sizeof(sDstBufInfo));
        pData[0] = pData[1] = pData[2] = NULL;
        pDecoder->DecodeFrameNoDelay(NULL, 0, pData, &sDstBufInfo);

        pDecoder->Uninitialize();
      }
      WelsDestroyDecoder(pDecoder);
    }
  }

  return 0;
}