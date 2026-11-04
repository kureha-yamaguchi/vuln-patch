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

// Probes the reference-marking / error-concealment path
// (CheckAndFinishLastPic -> MarkECFrameAsRef -> WelsMarkAsRef -> MMCO ->
// WelsDelLongFromListSetUnref -> SetUnRef). The suspected root cause is a
// stale picture pointer left in the ref lists after SyncPictureResolutionExt
// frees the picture buffers on a resolution change.
//
// Pass 1 keeps the reference harness byte mapping exactly, so the recorded
// PoC is still a valid seed. Later passes push the same bytes through other
// routes into the same region.

enum FeedMode {
  kPerNalNoDelay = 0,  // reference behaviour: DecodeFrameNoDelay per NAL
  kPerNalFrame2 = 1,   // DecodeFrame2 per NAL, explicit flush only at the end
  kWholeBuffer = 2     // all NALs in one call (resolution change inside one call)
};

static void RunPass(const uint8_t* pBuf, size_t size, int ecIdc, FeedMode mode) {
  ISVCDecoder* pDecoder = NULL;
  SDecodingParam sDecParam;
  memset(&sDecParam, 0, sizeof(sDecParam));
  SBufferInfo sDstBufInfo;
  memset(&sDstBufInfo, 0, sizeof(SBufferInfo));
  uint8_t* pData[3] = {NULL, NULL, NULL};
  int iLevelSetting = (int)WELS_LOG_QUIET;

  sDecParam.eEcActiveIdc = (decltype(sDecParam.eEcActiveIdc))ecIdc;
  sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;

  if (WelsCreateDecoder(&pDecoder) != 0 || pDecoder == NULL)
    return;
  pDecoder->Initialize(&sDecParam);
  pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

  if (mode == kWholeBuffer) {
    if (size > 0) {
      pDecoder->DecodeFrameNoDelay(pBuf, (int)size, pData, &sDstBufInfo);
      // Feed it again into the same decoder state: the DPB now holds pictures
      // from the first run, which exercises reuse after a resolution sync.
      memset(&sDstBufInfo, 0, sizeof(SBufferInfo));
      pDecoder->DecodeFrame2(pBuf, (int)size, pData, &sDstBufInfo);
      memset(&sDstBufInfo, 0, sizeof(SBufferInfo));
      pDecoder->DecodeFrame2(NULL, 0, pData, &sDstBufInfo);
    }
  } else {
    size_t iBufPos = 0;
    while (1) {
      if (iBufPos >= size) {
        int iEndOfStreamFlag = 1;
        pDecoder->SetOption(DECODER_OPTION_END_OF_STREAM, (void*)&iEndOfStreamFlag);
        break;
      }
      size_t i;
      size_t remain = size - iBufPos;
      // pBuf has 4 extra bytes (00 00 00 01) appended, so i == remain always matches.
      for (i = 0; i < remain; i++) {
        const uint8_t* p = pBuf + iBufPos + i;
        if (i > 0 && ((p[0] == 0 && p[1] == 0 && p[2] == 0 && p[3] == 1) ||
                      (p[0] == 0 && p[1] == 0 && p[2] == 1))) {
          break;
        }
      }
      size_t iSliceSize = i;
      if (iSliceSize < 4) {
        if (iSliceSize == 0)
          break;
        iBufPos += iSliceSize;
        continue;
      }
      if (mode == kPerNalNoDelay) {
        pDecoder->DecodeFrameNoDelay(pBuf + iBufPos, (int)iSliceSize, pData, &sDstBufInfo);
      } else {
        pDecoder->DecodeFrame2(pBuf + iBufPos, (int)iSliceSize, pData, &sDstBufInfo);
      }
      iBufPos += iSliceSize;
    }
    if (mode == kPerNalFrame2) {
      memset(&sDstBufInfo, 0, sizeof(SBufferInfo));
      pDecoder->DecodeFrame2(NULL, 0, pData, &sDstBufInfo);
    }
  }

  pDecoder->Uninitialize();
  WelsDestroyDecoder(pDecoder);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size == 0 || size > (1u << 20))
    return 0;

  std::unique_ptr<uint8_t[]> pBuf(new uint8_t[size + 4]);
  uint8_t uiStartCode[4] = {0, 0, 0, 1};
  memcpy(pBuf.get(), data, size);
  memcpy(pBuf.get() + size, &uiStartCode[0], 4);

  // Pass 1: exact reference mapping (ERROR_CON_SLICE_COPY = 2, NoDelay per NAL).
  RunPass(pBuf.get(), size, 2, kPerNalNoDelay);

  // Pass 2: the same NAL split under another non-disabled EC mode
  // (MarkECFrameAsRef requires EC != DISABLE), driven by DecodeFrame2 with a
  // delayed flush. The EC mode is picked from the bytes without consuming any.
  uint32_t h = 2166136261u;
  for (size_t k = 0; k < size; k += 16)
    h = (h ^ data[k]) * 16777619u;
  int ecAlt = 1 + (int)(h % 7);  // 1..7: frame copy, slice copy, cross-IDR, MV copy variants
  RunPass(pBuf.get(), size, ecAlt, kPerNalFrame2);

  // Pass 3: the whole stream in one call, so several SPS changes and AU
  // boundaries are processed within a single WelsDecodeBs invocation.
  RunPass(pBuf.get(), size + 4, (h & 0x100) ? 2 : ecAlt, kWholeBuffer);

  return 0;
}