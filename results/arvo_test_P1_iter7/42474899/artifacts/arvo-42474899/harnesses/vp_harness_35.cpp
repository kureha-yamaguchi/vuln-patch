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

// H4 route: drive the recorded-PoC bytes through the LEGACY public entry point
// ISVCDecoder::DecodeFrame(kpSrc, kiSrcLen, ppDst, pStride, iWidth, iHeight),
// which no accepted harness uses. That legacy entry fans into
// DecodeFrame2 -> WelsDecodeBs -> ConstructAccessUnit -> SyncPictureResolutionExt
// -> WelsRequestMem -> DecreasePicBuff, AND additionally walks the display/
// reorder output path (ReorderPicturesInDisplay) that the NoDelay path skips,
// opening a distinct route into the same DPB shrink-and-dangle region.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  int iLevelSetting = (int) WELS_LOG_QUIET;

  ISVCDecoder *pDecoder = NULL;
  SDecodingParam sDecParam;
  memset(&sDecParam, 0, sizeof(sDecParam));
  sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
  sDecParam.bParseOnly = false;

  if (WelsCreateDecoder(&pDecoder) != 0 || pDecoder == NULL)
    return 0;

  if (pDecoder->Initialize(&sDecParam) != 0) {
    WelsDestroyDecoder(pDecoder);
    return 0;
  }
  pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

  // Keep the reference harness's byte-to-API mapping EXACTLY: append a trailing
  // start code so the final NAL is terminated, then split on start codes and
  // feed each slice to the decoder as-is (no prefix, no re-encode).
  std::unique_ptr<uint8_t[]> pBuf(new uint8_t[size + 4]);
  memcpy(pBuf.get(), data, size);
  uint8_t uiStartCode[4] = {0, 0, 0, 1};
  memcpy(pBuf.get() + size, &uiStartCode[0], 4);

  // Outputs for the LEGACY DecodeFrame signature (drives ReorderPicturesInDisplay).
  unsigned char* pDataLegacy[3] = {NULL, NULL, NULL};
  int iStride[2] = {0, 0};
  int iWidth = 0;
  int iHeight = 0;

  // Also keep a DecodeFrame2-compatible output buffer for the flush step.
  uint8_t* pData2[3] = {NULL, NULL, NULL};
  SBufferInfo sDstBufInfo;

  int32_t iBufPos = 0;
  const int32_t iTotal = (int32_t)size;

  while (true) {
    if (iBufPos >= iTotal)
      break;

    int32_t i;
    for (i = 0; i < iTotal; i++) {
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

    // NEW ROUTE: legacy DecodeFrame entry point (not NoDelay / not DecodeFrame2).
    // Same bytes, same slice-at-a-time delivery as the reference harness, but
    // through the display-reorder output path into the DPB region.
    pDataLegacy[0] = pDataLegacy[1] = pDataLegacy[2] = NULL;
    iStride[0] = iStride[1] = 0;
    iWidth = 0;
    iHeight = 0;
    pDecoder->DecodeFrame(pBuf.get() + iBufPos, iSliceSize,
                          pDataLegacy, iStride, iWidth, iHeight);

    iBufPos += iSliceSize;
  }

  // Flush with the legacy entry too (NULL,0) to force end-of-stream reorder
  // output, re-entering ConstructAccessUnit/WelsDecodeBs via a different path.
  pDataLegacy[0] = pDataLegacy[1] = pDataLegacy[2] = NULL;
  iStride[0] = iStride[1] = 0;
  iWidth = 0;
  iHeight = 0;
  pDecoder->DecodeFrame(NULL, 0, pDataLegacy, iStride, iWidth, iHeight);

  // Query remaining-in-buffer count: exercises the reorder/display bookkeeping
  // that tracks DPB slots, a cheap cross-check that touches the same state the
  // DecreasePicBuff shrink mutates.
  int iRemain = 0;
  pDecoder->GetOption(DECODER_OPTION_NUM_OF_FRAMES_REMAINING_IN_BUFFER, &iRemain);

  // Oracle: the count of frames still queued for display must never be negative.
  // Any correct implementation keeps this non-negative; a DPB shrink that drops
  // or double-counts slots can make the reorder bookkeeping go inconsistent.
  if (iRemain < 0) {
    fprintf(stderr, "[oracle:dpb-remaining-negative] remaining=%d\n", iRemain);
    std::abort();
  }

  // Avoid feeding the dstInfo-based buffer path on teardown; just a benign
  // final flush through DecodeFrame2 to keep parity with the PoC shape while
  // staying off the bitstream-buffer-realloc (BsGetUe) path.
  (void)pData2;
  (void)sDstBufInfo;

  pDecoder->Uninitialize();
  WelsDestroyDecoder(pDecoder);
  return 0;
}