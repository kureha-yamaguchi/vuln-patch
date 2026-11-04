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

// Route: drive the bitstream through ISVCDecoder::DecodeFrame2 directly
// (buffered mode, AU construction triggered by the *next* NAL rather than an
// immediate flush), with a distinct per-NAL input timestamp so DPB pictures
// carry varied uiTimeStamp values (the field the patched DecreasePicBuff code
// used to match references on). Also queries decoder state via GetOption
// between NALs.

extern "C" int LLVMFuzzer_oracle_unused(void);

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 4)
    return 0;

  int iLevelSetting = (int) WELS_LOG_QUIET;

  ISVCDecoder *pDecoder = NULL;
  SDecodingParam sDecParam;
  memset(&sDecParam, 0, sizeof(sDecParam));
  sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;

  if (WelsCreateDecoder(&pDecoder) != 0 || pDecoder == NULL)
    return 0;

  if (pDecoder->Initialize(&sDecParam) != 0) {
    WelsDestroyDecoder(pDecoder);
    return 0;
  }
  pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

  // Build buffer identical to reference harness (append a trailing start code
  // so the final NAL has a terminator), preserving the bytes-to-API mapping
  // that makes the recorded PoC a valid seed.
  std::unique_ptr<uint8_t[]> pBuf(new uint8_t[size + 4]);
  memcpy(pBuf.get(), data, size);
  uint8_t uiStartCode[4] = {0, 0, 0, 1};
  memcpy(pBuf.get() + size, &uiStartCode[0], 4);

  const int32_t iTotal = (int32_t)size;
  int32_t iBufPos = 0;
  uint8_t *pData[3] = {NULL, NULL, NULL};

  SBufferInfo sDstBufInfo;
  unsigned long long uiTs = 1;

  // Slice the stream into NAL units the same way the reference harness does,
  // but feed each one through DecodeFrame2 (the buffered entry point, NOT
  // DecodeFrameNoDelay) with a monotonically increasing input timestamp.
  while (iBufPos < iTotal) {
    int32_t i;
    for (i = 0; i < iTotal; i++) {
      int32_t p = iBufPos + i;
      if (((pBuf[p] == 0 && pBuf[p + 1] == 0 && pBuf[p + 2] == 0 && pBuf[p + 3] == 1) && i > 0) ||
          ((pBuf[p] == 0 && pBuf[p + 1] == 0 && pBuf[p + 2] == 1) && i > 0)) {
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
    sDstBufInfo.uiInBsTimeStamp = uiTs++;

    pData[0] = pData[1] = pData[2] = NULL;
    pDecoder->DecodeFrame2(pBuf.get() + iBufPos, iSliceSize, pData, &sDstBufInfo);

    // Exercise option/state query path between NALs; a different route than
    // the reference harness takes.
    int32_t iEndOfStream = 0;
    pDecoder->GetOption(DECODER_OPTION_END_OF_STREAM, &iEndOfStream);

    iBufPos += iSliceSize;
  }

  // Flush the buffered AU: this is where the last queued frame is actually
  // constructed, potentially triggering SyncPictureResolutionExt ->
  // WelsRequestMem -> DecreasePicBuff on a fresh sequence boundary with
  // the varied timestamps established above.
  memset(&sDstBufInfo, 0, sizeof(SBufferInfo));
  sDstBufInfo.uiInBsTimeStamp = uiTs++;
  pData[0] = pData[1] = pData[2] = NULL;
  pDecoder->DecodeFrame2(NULL, 0, pData, &sDstBufInfo);

  int32_t iEndOfStreamFlag = 1;
  pDecoder->SetOption(DECODER_OPTION_END_OF_STREAM, (void*)&iEndOfStreamFlag);

  // One more flush after signalling end-of-stream to drive ReorderPicturesInDisplay.
  memset(&sDstBufInfo, 0, sizeof(SBufferInfo));
  pData[0] = pData[1] = pData[2] = NULL;
  pDecoder->DecodeFrame2(NULL, 0, pData, &sDstBufInfo);

  pDecoder->Uninitialize();
  WelsDestroyDecoder(pDecoder);

  return 0;
}