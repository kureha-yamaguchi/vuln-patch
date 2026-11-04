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

// First harness: most direct route into WelsRequestMem/DecreasePicBuff.
//
// The patched region sits behind SyncPictureResolutionExt -> WelsRequestMem,
// which only runs on a "new sequence begin" (fresh SPS) that changes the
// picture queue size / resolution. DecreasePicBuff is hit when the ref-list
// size shrinks. The recorded PoC contains multiple SPS/PPS/slice NALs; to
// exercise the realloc path we must let references accumulate and then let a
// later SPS force the DPB to shrink.
//
// We keep the reference harness's bytes->API mapping (append a trailing start
// code, feed raw NAL-ish bytes directly to the decoder), but instead of
// slicing NAL-by-NAL and calling DecodeFrameNoDelay per slice, we drive the
// decoder in two different ways so the fuzzer can explore more of the region:
//   (A) feed the whole buffer as one chunk (single AU boundary handling), and
//   (B) feed slice-by-slice like the original, then re-feed the whole thing.
// Both routes go DecodeFrameNoDelay -> DecodeFrame2 -> WelsDecodeBs ->
// ConstructAccessUnit -> SyncPictureResolutionExt -> WelsRequestMem ->
// DecreasePicBuff.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0 || size > (1u << 20))
    return 0;

  int iLevelSetting = (int) WELS_LOG_QUIET;
  ISVCDecoder *pDecoder = NULL;
  SDecodingParam sDecParam;
  memset(&sDecParam, 0, sizeof(sDecParam));
  SBufferInfo sDstBufInfo;

  // Buffer with a trailing start code so the final NAL is terminated,
  // exactly matching the reference harness's byte mapping.
  std::unique_ptr<uint8_t[]> pBuf(new uint8_t[size + 4]);
  const uint8_t uiStartCode[4] = {0, 0, 0, 1};
  memcpy(pBuf.get(), data, size);
  memcpy(pBuf.get() + size, &uiStartCode[0], 4);
  const int32_t iTotalLen = (int32_t)size;  // feed the raw input region only

  sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;

  if (WelsCreateDecoder(&pDecoder) != 0 || pDecoder == NULL)
    return 0;

  if (pDecoder->Initialize(&sDecParam) != 0) {
    WelsDestroyDecoder(pDecoder);
    return 0;
  }
  pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

  uint8_t *pData[3] = {NULL, NULL, NULL};

  // Route A: slice-by-slice decode (same carving logic as the reference
  // harness so the recorded PoC maps cleanly and its NAL sequence of
  // SPS/PPS/slice/.../SPS/PPS is replayed in order, driving the
  // new-sequence-begin -> WelsRequestMem transitions).
  {
    int32_t iBufPos = 0;
    while (iBufPos < iTotalLen) {
      int32_t i;
      int32_t iLimit = iTotalLen - iBufPos;
      for (i = 0; i < iLimit; i++) {
        // Scan for next start code (00 00 00 01 or 00 00 01), i>0.
        if (i > 0 &&
            ((pBuf[iBufPos + i] == 0 && pBuf[iBufPos + i + 1] == 0 &&
              pBuf[iBufPos + i + 2] == 0 && pBuf[iBufPos + i + 3] == 1) ||
             (pBuf[iBufPos + i] == 0 && pBuf[iBufPos + i + 1] == 0 &&
              pBuf[iBufPos + i + 2] == 1))) {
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
      memset(&sDstBufInfo, 0, sizeof(SBufferInfo));
      pData[0] = pData[1] = pData[2] = NULL;
      pDecoder->DecodeFrameNoDelay(pBuf.get() + iBufPos, iSliceSize, pData,
                                   &sDstBufInfo);
      iBufPos += iSliceSize;
    }
    int32_t iEnd = 1;
    pDecoder->SetOption(DECODER_OPTION_END_OF_STREAM, (void *)&iEnd);
  }

  // Route B (diverge): feed the entire buffer as a single call. WelsDecodeBs
  // itself walks NAL boundaries internally, so this exercises the same
  // ConstructAccessUnit -> SyncPictureResolutionExt path through a different
  // AU-assembly flow than route A. Re-using the same already-initialized
  // decoder means any ref pictures and DPB state built up in route A are still
  // live, maximizing the chance of a shrink in DecreasePicBuff that leaves
  // stale pRefPic back-references (the patched root cause).
  {
    memset(&sDstBufInfo, 0, sizeof(SBufferInfo));
    pData[0] = pData[1] = pData[2] = NULL;
    pDecoder->DecodeFrameNoDelay(pBuf.get(), iTotalLen, pData, &sDstBufInfo);

    // Flush any pending output.
    memset(&sDstBufInfo, 0, sizeof(SBufferInfo));
    pData[0] = pData[1] = pData[2] = NULL;
    pDecoder->DecodeFrameNoDelay(NULL, 0, pData, &sDstBufInfo);

    int32_t iEnd = 1;
    pDecoder->SetOption(DECODER_OPTION_END_OF_STREAM, (void *)&iEnd);
  }

  pDecoder->Uninitialize();
  WelsDestroyDecoder(pDecoder);
  return 0;
}