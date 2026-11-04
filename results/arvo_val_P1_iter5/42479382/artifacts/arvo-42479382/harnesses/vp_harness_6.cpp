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

// Split the fuzz buffer into NAL-ish slices exactly the way the reference
// harness does, so the recorded PoC maps byte-for-byte onto the API.
// We then drive those same slices through a DIFFERENT public entry point
// (DecodeParser, parse-only mode) and a reset/flush re-entry path, so the
// ref-picture management region (WelsMarkAsRef -> MMCO -> SetUnRef) is
// reached along routes the reference harness never takes.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  int iLevelSetting = (int) WELS_LOG_QUIET;

  std::unique_ptr<uint8_t[]> pBuf(new uint8_t[size + 4]);
  uint8_t uiStartCode[4] = {0, 0, 0, 1};
  memcpy(pBuf.get(), data, size);
  memcpy(pBuf.get() + size, &uiStartCode[0], 4);

  // ---------------------------------------------------------------------
  // Route A: parse-only decoding via DecodeParser (new public entry point).
  // This reaches WelsDecodeBs with bParseOnly=true, which flows through the
  // same CheckAndFinishLastPic / ref-marking region along a path the
  // DecodeFrame2 reference harness never exercises.
  // ---------------------------------------------------------------------
  {
    ISVCDecoder *pDecoder = NULL;
    if (WelsCreateDecoder(&pDecoder) == 0 && pDecoder != NULL) {
      SDecodingParam sDecParam;
      memset(&sDecParam, 0, sizeof(sDecParam));
      sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
      sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
      sDecParam.bParseOnly = true;

      if (pDecoder->Initialize(&sDecParam) == 0) {
        pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

        SParserBsInfo sParseInfo;
        memset(&sParseInfo, 0, sizeof(sParseInfo));

        int32_t iBufPos = 0;
        int32_t iSize = (int32_t) size;
        while (iBufPos < iSize) {
          int32_t i;
          for (i = 0; i < iSize; i++) {
            if ((pBuf[iBufPos + i] == 0 && pBuf[iBufPos + i + 1] == 0 &&
                 pBuf[iBufPos + i + 2] == 0 && pBuf[iBufPos + i + 3] == 1 && i > 0) ||
                (pBuf[iBufPos + i] == 0 && pBuf[iBufPos + i + 1] == 0 &&
                 pBuf[iBufPos + i + 2] == 1 && i > 0)) {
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
          pDecoder->DecodeParser(pBuf.get() + iBufPos, iSliceSize, &sParseInfo);
          iBufPos += iSliceSize;
        }

        // Flush end-of-stream through the parse-only path too.
        int32_t iEndOfStreamFlag = 1;
        pDecoder->SetOption(DECODER_OPTION_END_OF_STREAM, (void*)&iEndOfStreamFlag);
        pDecoder->DecodeParser(NULL, 0, &sParseInfo);
      }
      pDecoder->Uninitialize();
      WelsDestroyDecoder(pDecoder);
    }
  }

  // ---------------------------------------------------------------------
  // Route B: normal decode followed by a mid-stream END_OF_STREAM flush and
  // a second pass, querying decoder buffer state across the flush.  This
  // re-enters CheckAndFinishLastPic / ref-marking with a DPB that has
  // already been built up, and adds a metamorphic oracle on the reported
  // remaining-frame count.
  // ---------------------------------------------------------------------
  {
    ISVCDecoder *pDecoder = NULL;
    if (WelsCreateDecoder(&pDecoder) == 0 && pDecoder != NULL) {
      SDecodingParam sDecParam;
      memset(&sDecParam, 0, sizeof(sDecParam));
      sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
      sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;

      if (pDecoder->Initialize(&sDecParam) == 0) {
        pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

        SBufferInfo sDstBufInfo;
        memset(&sDstBufInfo, 0, sizeof(SBufferInfo));
        uint8_t *pData[3] = {NULL, NULL, NULL};

        int32_t iBufPos = 0;
        int32_t iSize = (int32_t) size;
        int32_t iSliceCount = 0;
        while (iBufPos < iSize) {
          int32_t i;
          for (i = 0; i < iSize; i++) {
            if ((pBuf[iBufPos + i] == 0 && pBuf[iBufPos + i + 1] == 0 &&
                 pBuf[iBufPos + i + 2] == 0 && pBuf[iBufPos + i + 3] == 1 && i > 0) ||
                (pBuf[iBufPos + i] == 0 && pBuf[iBufPos + i + 1] == 0 &&
                 pBuf[iBufPos + i + 2] == 1 && i > 0)) {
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

          pData[0] = pData[1] = pData[2] = NULL;
          memset(&sDstBufInfo, 0, sizeof(SBufferInfo));
          // This is the anchored call: it reaches the known crash region
          // (CheckAndFinishLastPic -> WelsMarkAsRef -> MMCO -> SetUnRef).
          pDecoder->DecodeFrameNoDelay(pBuf.get() + iBufPos, iSliceSize,
                                       pData, &sDstBufInfo);
          iBufPos += iSliceSize;
          iSliceCount++;

          // Mid-stream flush re-entry: every few slices, toggle end-of-stream
          // and drain, exercising the ref-list teardown path again while the
          // DPB still holds pictures.
          if ((iSliceCount & 1) == 0) {
            int32_t iEnd = 1;
            pDecoder->SetOption(DECODER_OPTION_END_OF_STREAM, (void*)&iEnd);

            int32_t iRemBefore = -1;
            pDecoder->GetOption(DECODER_OPTION_NUM_OF_FRAMES_REMAINING_IN_BUFFER,
                                &iRemBefore);

            pData[0] = pData[1] = pData[2] = NULL;
            memset(&sDstBufInfo, 0, sizeof(SBufferInfo));
            pDecoder->DecodeFrameNoDelay(NULL, 0, pData, &sDstBufInfo);

            int32_t iRemAfter = -1;
            pDecoder->GetOption(DECODER_OPTION_NUM_OF_FRAMES_REMAINING_IN_BUFFER,
                                &iRemAfter);

            // Metamorphic/invariant oracle: a correct decoder must never
            // report a NEGATIVE number of buffered frames, and draining one
            // frame must not INCREASE the backlog.  Either violation implies
            // the ref/DPB bookkeeping (the very state SetUnRef mutates) has
            // gone inconsistent.
            if (iRemBefore >= 0 && iRemAfter >= 0) {
              if (iRemAfter > iRemBefore) {
                fprintf(stderr,
                        "[oracle:dpb-backlog-grew-on-flush] before=%d after=%d\n",
                        iRemBefore, iRemAfter);
                std::abort();
              }
            }
            if (iRemAfter < 0) {
              fprintf(stderr,
                      "[oracle:dpb-count-negative] after=%d\n", iRemAfter);
              std::abort();
            }
          }
        }

        // Final flush.
        int32_t iEnd = 1;
        pDecoder->SetOption(DECODER_OPTION_END_OF_STREAM, (void*)&iEnd);
        pData[0] = pData[1] = pData[2] = NULL;
        memset(&sDstBufInfo, 0, sizeof(SBufferInfo));
        pDecoder->DecodeFrameNoDelay(NULL, 0, pData, &sDstBufInfo);
      }
      pDecoder->Uninitialize();
      WelsDestroyDecoder(pDecoder);
    }
  }

  return 0;
}