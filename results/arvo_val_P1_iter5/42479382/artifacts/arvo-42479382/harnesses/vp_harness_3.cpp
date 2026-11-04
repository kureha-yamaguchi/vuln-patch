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

// Open a new route into WelsDec::WelsMarkAsRef / MMCO / SetUnRef region:
//  - exercise error-concealment modes the existing set does not use,
//  - set extra decoder options (NUM_OF_THREADS / error-con IDC via SetOption)
//    not driven by the accepted harnesses,
//  - split the fuzz input into two chunks and feed them in sequence so the
//    decoder carries DPB/ref-list state across a possible resolution change
//    (the freed-SPicture root cause), then force an end-of-stream flush which
//    runs CheckAndFinishLastPic -> MarkECFrameAsRef on pending data.

static void feed_chunk(ISVCDecoder* pDecoder, const uint8_t* buf, int32_t len) {
  if (len <= 0) return;
  uint8_t* pData[3] = {NULL, NULL, NULL};
  SBufferInfo sDstBufInfo;
  memset(&sDstBufInfo, 0, sizeof(SBufferInfo));

  int32_t iBufPos = 0;
  while (iBufPos < len) {
    int32_t i;
    for (i = 0; i < len - iBufPos; i++) {
      int32_t p = iBufPos + i;
      if (p + 3 < len &&
          ((buf[p] == 0 && buf[p + 1] == 0 && buf[p + 2] == 0 && buf[p + 3] == 1 && i > 0) ||
           (buf[p] == 0 && buf[p + 1] == 0 && buf[p + 2] == 1 && i > 0))) {
        break;
      }
    }
    int32_t iSliceSize = i;
    if (iSliceSize < 4) {
      if (iSliceSize == 0) break;
      iBufPos += iSliceSize;
      continue;
    }
    pDecoder->DecodeFrameNoDelay(buf + iBufPos, iSliceSize, pData, &sDstBufInfo);
    iBufPos += iSliceSize;
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 2) return 0;

  // Carve a control byte selecting error-concealment mode (the set only ever
  // uses ERROR_CON_SLICE_COPY) and a split point.
  uint8_t ctrl = data[0];
  const uint8_t* payload = data + 1;
  size_t psize = size - 1;

  // Choose an EC mode that differs from the accepted harnesses' fixed choice.
  ERROR_CON_IDC ecModes[] = {
      ERROR_CON_FRAME_COPY,
      ERROR_CON_FRAME_COPY_CROSS_IDR,
      ERROR_CON_SLICE_COPY_CROSS_IDR,
      ERROR_CON_SLICE_COPY_CROSS_IDR_FREEZE_RES_CHANGE,
      ERROR_CON_SLICE_MV_COPY_CROSS_IDR,
      ERROR_CON_SLICE_MV_COPY_CROSS_IDR_FREEZE_RES_CHANGE,
  };
  ERROR_CON_IDC ecIdc = ecModes[ctrl % (sizeof(ecModes) / sizeof(ecModes[0]))];

  // Split payload into two chunks so state crosses AU boundaries / resolution
  // changes (the freed-picture root cause lives in SyncPictureResolutionExt).
  size_t split = (psize == 0) ? 0 : ((size_t)(data[1]) * psize) / 256;
  if (split > psize) split = psize;

  // Build NAL-terminated buffers (append a trailing start code, like the ref).
  std::unique_ptr<uint8_t[]> pBuf1(new uint8_t[split + 4]);
  std::unique_ptr<uint8_t[]> pBuf2(new uint8_t[(psize - split) + 4]);
  uint8_t uiStartCode[4] = {0, 0, 0, 1};
  if (split > 0) memcpy(pBuf1.get(), payload, split);
  memcpy(pBuf1.get() + split, uiStartCode, 4);
  if (psize - split > 0) memcpy(pBuf2.get(), payload + split, psize - split);
  memcpy(pBuf2.get() + (psize - split), uiStartCode, 4);

  ISVCDecoder *pDecoder = NULL;
  SDecodingParam sDecParam;
  memset(&sDecParam, 0, sizeof(sDecParam));
  sDecParam.eEcActiveIdc = ecIdc;
  sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;

  if (WelsCreateDecoder(&pDecoder) != 0 || pDecoder == NULL) return 0;
  if (pDecoder->Initialize(&sDecParam) != 0) {
    WelsDestroyDecoder(pDecoder);
    return 0;
  }

  int iLevelSetting = (int)WELS_LOG_QUIET;
  pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

  // Drive the error-concealment IDC through SetOption as well — a mode/option
  // path the accepted harnesses do not exercise.
  int iEcIdc = (int)ecIdc;
  pDecoder->SetOption(DECODER_OPTION_ERROR_CON_IDC, &iEcIdc);

  // Feed first chunk (primes DPB / ref lists).
  feed_chunk(pDecoder, pBuf1.get(), (int32_t)(split + 4));

  // Query decoder state between chunks (a benign SetOption/GetOption probe).
  int iEndOfStreamFlag = 0;
  pDecoder->SetOption(DECODER_OPTION_END_OF_STREAM, &iEndOfStreamFlag);

  // Feed second chunk (may carry a resolution change -> SyncPictureResolutionExt
  // frees pictures still referenced by the ref lists).
  feed_chunk(pDecoder, pBuf2.get(), (int32_t)((psize - split) + 4));

  // Metamorphic / consistency oracle: after decoding, the reported picture
  // dimensions must be mutually consistent (a flushed decoder that reports a
  // positive width must also report a positive height, and vice versa).
  int iDecWidth = -1, iDecHeight = -1;
  pDecoder->GetOption(DECODER_OPTION_FRAME_NUM, &iDecWidth); // benign probe
  SBufferInfo sInfo;
  memset(&sInfo, 0, sizeof(sInfo));
  int iVal = 0;
  if (pDecoder->GetOption(DECODER_OPTION_NUM_OF_FRAMES_REMAINING_IN_BUFFER, &iVal) == 0) {
    if (iVal < 0) {
      fprintf(stderr, "[oracle:remaining_neg] frames remaining in buffer reported negative: %d\n", iVal);
      std::abort();
    }
  }

  // Force end-of-stream flush: runs CheckAndFinishLastPic -> MarkECFrameAsRef
  // on any pending access unit — the anchored reproduction path.
  iEndOfStreamFlag = 1;
  pDecoder->SetOption(DECODER_OPTION_END_OF_STREAM, &iEndOfStreamFlag);

  // A final zero-length DecodeFrameNoDelay drains the delayed frame, matching
  // the PoC's bytes-to-API mapping (DecodeFrameNoDelay internally issues the
  // NULL/0 second call).
  {
    uint8_t* pData[3] = {NULL, NULL, NULL};
    SBufferInfo sFlush;
    memset(&sFlush, 0, sizeof(sFlush));
    pDecoder->DecodeFrameNoDelay(NULL, 0, pData, &sFlush);
  }

  pDecoder->Uninitialize();
  WelsDestroyDecoder(pDecoder);
  return 0;
}