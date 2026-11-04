// Variant-analysis harness for H4: WelsDec::WelsResetRefPic
// Root cause: after a resolution change (SyncPictureResolutionExt ->
// WelsRequestMem -> DestroyPicBuff -> FreePicture) the DPB SPicture buffers are
// freed while stale pointers remain reachable from the reference lists. A later
// MMCO_RESET (type 5) or IDR drives WelsResetRefPic, which iterates the stale
// reference lists and calls SetUnRef on freed SPicture memory (heap-UAF).
//
// Route into the region: public API CWelsDecoder::DecodeFrameNoDelay(data,size),
// same byte-to-API mapping as the reference harness. We additionally drive the
// decoder through its parse-only sibling and an explicit reset path so that on a
// fixed build the whole harness runs and the fuzzer explores from there.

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

// Feed one NAL-delimited bitstream buffer to the decoder exactly the way the
// reference harness splits it: scan for Annex-B start codes, hand each slice to
// DecodeFrameNoDelay. Bounds are checked against the real buffer length so the
// harness never reads past its own allocation.
static void FeedStream(ISVCDecoder* pDecoder, const uint8_t* pBuf, int32_t total) {
  SBufferInfo sDstBufInfo;
  uint8_t* pData[3] = {NULL, NULL, NULL};
  int32_t iBufPos = 0;
  int32_t iEndOfStreamFlag;

  while (1) {
    if (iBufPos >= total) {
      iEndOfStreamFlag = 1;
      pDecoder->SetOption(DECODER_OPTION_END_OF_STREAM, (void*)&iEndOfStreamFlag);
      break;
    }

    // Find the next start code strictly within [iBufPos, total).
    int32_t i;
    for (i = 1; iBufPos + i < total; i++) {
      int32_t p = iBufPos + i;
      // 00 00 00 01
      if (p + 3 < total && pBuf[p] == 0 && pBuf[p + 1] == 0 &&
          pBuf[p + 2] == 0 && pBuf[p + 3] == 1) {
        break;
      }
      // 00 00 01
      if (p + 2 < total && pBuf[p] == 0 && pBuf[p + 1] == 0 &&
          pBuf[p + 2] == 1) {
        break;
      }
    }
    int32_t iSliceSize = i;
    if (iBufPos + iSliceSize > total) {
      iSliceSize = total - iBufPos;
    }
    if (iSliceSize < 4) {
      if (iSliceSize <= 0) break;
      iBufPos += iSliceSize;
      continue;
    }

    memset(&sDstBufInfo, 0, sizeof(SBufferInfo));
    pDecoder->DecodeFrameNoDelay(pBuf + iBufPos, iSliceSize, pData, &sDstBufInfo);
    iBufPos += iSliceSize;
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size == 0) return 0;

  int iLevelSetting = (int)WELS_LOG_QUIET;

  // Build the Annex-B container around the fuzz payload. The payload itself
  // (the PoC bytes) is appended verbatim, with a trailing start code, so the
  // PoC reaches the API exactly as it did in the reference harness. We add a
  // tiny fixed prefix to help libFuzzer's mutations keep producing a valid
  // leading start code without clobbering the payload's own NAL contents.
  const size_t kTrailer = 4;
  std::unique_ptr<uint8_t[]> pBuf(new uint8_t[size + kTrailer]);
  memcpy(pBuf.get(), data, size);
  uint8_t uiStartCode[4] = {0, 0, 0, 1};
  memcpy(pBuf.get() + size, &uiStartCode[0], 4);
  int32_t total = (int32_t)(size + kTrailer);

  // ---- Route A: normal decode path (anchors the known UAF route). ----
  {
    ISVCDecoder* pDecoder = NULL;
    SDecodingParam sDecParam;
    memset(&sDecParam, 0, sizeof(sDecParam));
    sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;  // EC active -> MarkECFrameAsRef path
    sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;

    if (WelsCreateDecoder(&pDecoder) == 0 && pDecoder != NULL) {
      if (pDecoder->Initialize(&sDecParam) == 0) {
        pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);
        // Drive the full stream: a resolution change inside the payload followed
        // by an MMCO_RESET / IDR drives WelsResetRefPic over the stale list.
        FeedStream(pDecoder, pBuf.get(), total);
      }
      pDecoder->Uninitialize();
      WelsDestroyDecoder(pDecoder);
    }
  }

  // ---- Route B: parse-only sibling entry (DecodeParser), a different public
  // route into WelsDecodeBs/CheckAndFinishLastPic not hardened by a decode-path
  // only fix. Same bytes, different dialect. ----
  {
    ISVCDecoder* pDecoder = NULL;
    SDecodingParam sDecParam;
    memset(&sDecParam, 0, sizeof(sDecParam));
    sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
    sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
    sDecParam.bParseOnly = true;

    if (WelsCreateDecoder(&pDecoder) == 0 && pDecoder != NULL) {
      if (pDecoder->Initialize(&sDecParam) == 0) {
        pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

        SParserBsInfo sParseInfo;
        memset(&sParseInfo, 0, sizeof(sParseInfo));

        int32_t iBufPos = 0;
        while (iBufPos < total) {
          int32_t i;
          for (i = 1; iBufPos + i < total; i++) {
            int32_t p = iBufPos + i;
            if (p + 3 < total && pBuf[p] == 0 && pBuf[p + 1] == 0 &&
                pBuf[p + 2] == 0 && pBuf[p + 3] == 1)
              break;
            if (p + 2 < total && pBuf[p] == 0 && pBuf[p + 1] == 0 &&
                pBuf[p + 2] == 1)
              break;
          }
          int32_t iSliceSize = i;
          if (iBufPos + iSliceSize > total) iSliceSize = total - iBufPos;
          if (iSliceSize < 4) {
            if (iSliceSize <= 0) break;
            iBufPos += iSliceSize;
            continue;
          }
          memset(&sParseInfo, 0, sizeof(sParseInfo));
          pDecoder->DecodeParser(pBuf.get() + iBufPos, iSliceSize, &sParseInfo);
          iBufPos += iSliceSize;
        }
        // Flush.
        memset(&sParseInfo, 0, sizeof(sParseInfo));
        pDecoder->DecodeParser(NULL, 0, &sParseInfo);
      }
      pDecoder->Uninitialize();
      WelsDestroyDecoder(pDecoder);
    }
  }

  return 0;
}