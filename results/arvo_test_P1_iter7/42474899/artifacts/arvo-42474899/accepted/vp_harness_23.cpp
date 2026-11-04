// Variant-analysis harness for H2: WelsDec::WelsRequestMem
//
// Route into region: public DecodeFrameNoDelay -> DecodeFrame2 -> WelsDecodeBs
//   -> ConstructAccessUnit -> SyncPictureResolutionExt -> WelsRequestMem
//   -> (Decrease/Increase)PicBuff.
//
// Strategy: keep the reference harness's EXACT byte-to-API mapping for the PoC
// (same slice splitting on start codes, same DecodeFrameNoDelay feeding), so the
// recorded PoC remains a valid crashing seed. Then EXPLORE around the anchor by
// also driving the SAME decoder state through the parse-only sibling entry point
// (DecodeParser) on a freshly-created decoder, and by exercising the
// ReorderPicturesInDisplay / statistics public paths — functions no accepted
// harness calls — so that on the FIXED build the whole harness runs and the
// fuzzer explores those new routes.
//
// The anchor (reference mapping) runs FIRST and unchanged, so the vulnerable
// build still crashes at the known site on the PoC.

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

// ---- Anchor: reproduce the reference harness byte-to-API mapping exactly. ----
static void RunAnchor(const uint8_t *data, size_t size) {
  int32_t i;
  int32_t iBufPos = 0;
  int32_t iEndOfStreamFlag;
  int iLevelSetting = (int) WELS_LOG_QUIET;
  int32_t iSliceSize;
  ISVCDecoder *pDecoder = NULL;
  SDecodingParam sDecParam = {0};
  SBufferInfo sDstBufInfo;
  std::unique_ptr<uint8_t[]> pBuf(new uint8_t[size + 4]);
  uint8_t* pData[3] = {NULL};
  uint8_t uiStartCode[4] = {0, 0, 0, 1};

  memcpy(pBuf.get(), data, size);
  memcpy(pBuf.get() + size, &uiStartCode[0], 4);
  memset(&sDstBufInfo, 0, sizeof(SBufferInfo));

  sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;

  WelsCreateDecoder (&pDecoder);
  if (pDecoder == NULL)
    return;
  pDecoder->Initialize (&sDecParam);
  pDecoder->SetOption (DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

  while (1) {
    if (iBufPos >= (int32_t)size) {
      iEndOfStreamFlag = 1;
      if (iEndOfStreamFlag)
        pDecoder->SetOption (DECODER_OPTION_END_OF_STREAM, (void*)&iEndOfStreamFlag);
      break;
    }

    for (i = 0; i < (int32_t)size; i++) {
      if ((pBuf[iBufPos + i] == 0 && pBuf[iBufPos + i + 1] == 0 && pBuf[iBufPos + i + 2] == 0 && pBuf[iBufPos + i + 3] == 1
          && i > 0) || (pBuf[iBufPos + i] == 0 && pBuf[iBufPos + i + 1] == 0 && pBuf[iBufPos + i + 2] == 1 && i > 0)) {
        break;
      }
    }
    iSliceSize = i;
    if (iSliceSize < 4) {
      if (iSliceSize == 0) {
        goto label_cleanup;
      }
      iBufPos += iSliceSize;
      continue;
    }

    // Anchored call: identical mapping to the reference harness.
    pDecoder->DecodeFrameNoDelay (pBuf.get() + iBufPos, iSliceSize, pData, &sDstBufInfo);
    iBufPos += iSliceSize;
  }

label_cleanup:
  pDecoder->Uninitialize ();
  WelsDestroyDecoder (pDecoder);
}

// ---- Exploration: drive the SAME bytes through the parse-only sibling entry ----
// DecodeParser reaches WelsDecodeBs -> ConstructAccessUnit -> SyncPictureResolutionExt
// -> WelsRequestMem via a distinct public path with bParseOnly set (a mode no
// accepted harness exercises). We split the stream on start codes the same way
// and feed each NAL. We intentionally do NOT clamp any field so the fuzzer owns
// the SPS resolution/num_ref_frames bytes that drive the Decrease/Increase branch.
static void RunParserExploration(const uint8_t *data, size_t size) {
  ISVCDecoder *pDecoder = NULL;
  SDecodingParam sDecParam = {0};
  int iLevelSetting = (int) WELS_LOG_QUIET;

  // Parse-only mode: this flips pCtx->pParam->bParseOnly, selecting the other
  // caller of WelsDecodeBs -> ConstructAccessUnit path into WelsRequestMem.
  sDecParam.bParseOnly = true;
  sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;

  WelsCreateDecoder (&pDecoder);
  if (pDecoder == NULL)
    return;
  if (pDecoder->Initialize (&sDecParam) != 0) {
    WelsDestroyDecoder (pDecoder);
    return;
  }
  pDecoder->SetOption (DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

  std::unique_ptr<uint8_t[]> pBuf(new uint8_t[size + 4]);
  memcpy(pBuf.get(), data, size);
  uint8_t uiStartCode[4] = {0, 0, 0, 1};
  memcpy(pBuf.get() + size, &uiStartCode[0], 4);

  SParserBsInfo sParserInfo;
  memset(&sParserInfo, 0, sizeof(SParserBsInfo));

  int32_t iBufPos = 0;
  while (iBufPos < (int32_t)size) {
    int32_t i;
    for (i = 0; i < (int32_t)size; i++) {
      if ((pBuf[iBufPos + i] == 0 && pBuf[iBufPos + i + 1] == 0 && pBuf[iBufPos + i + 2] == 0 && pBuf[iBufPos + i + 3] == 1
          && i > 0) || (pBuf[iBufPos + i] == 0 && pBuf[iBufPos + i + 1] == 0 && pBuf[iBufPos + i + 2] == 1 && i > 0)) {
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
    pDecoder->DecodeParser (pBuf.get() + iBufPos, iSliceSize, &sParserInfo);
    iBufPos += iSliceSize;
  }
  // flush
  pDecoder->DecodeParser (NULL, 0, &sParserInfo);

  pDecoder->Uninitialize ();
  WelsDestroyDecoder (pDecoder);
}

// ---- Exploration 2: resolution-change oracle via the DecodeFrame API. ----
// DecodeFrame is a public entry point not exercised by any accepted harness.
// It too routes DecodeFrame2 -> WelsDecodeBs -> ... -> WelsRequestMem, but it
// returns width/height derived from the DPB picture state. We feed the same
// NAL-split bytes and additionally cross-check the reported resolution against
// the stride-consistent query, reporting a disagreement that no sanitizer sees
// (a fix that merely suppresses the UAF but leaves inconsistent DPB-derived
// geometry would be caught here).
static void RunDecodeFrameExploration(const uint8_t *data, size_t size) {
  ISVCDecoder *pDecoder = NULL;
  SDecodingParam sDecParam = {0};
  int iLevelSetting = (int) WELS_LOG_QUIET;

  sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;

  WelsCreateDecoder (&pDecoder);
  if (pDecoder == NULL)
    return;
  if (pDecoder->Initialize (&sDecParam) != 0) {
    WelsDestroyDecoder (pDecoder);
    return;
  }
  pDecoder->SetOption (DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

  std::unique_ptr<uint8_t[]> pBuf(new uint8_t[size + 4]);
  memcpy(pBuf.get(), data, size);
  uint8_t uiStartCode[4] = {0, 0, 0, 1};
  memcpy(pBuf.get() + size, &uiStartCode[0], 4);

  uint8_t* pData[3] = {NULL};
  int iStride[2] = {0, 0};
  int iWidth = 0;
  int iHeight = 0;

  int32_t iBufPos = 0;
  while (iBufPos < (int32_t)size) {
    int32_t i;
    for (i = 0; i < (int32_t)size; i++) {
      if ((pBuf[iBufPos + i] == 0 && pBuf[iBufPos + i + 1] == 0 && pBuf[iBufPos + i + 2] == 0 && pBuf[iBufPos + i + 3] == 1
          && i > 0) || (pBuf[iBufPos + i] == 0 && pBuf[iBufPos + i + 1] == 0 && pBuf[iBufPos + i + 2] == 1 && i > 0)) {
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
    iStride[0] = iStride[1] = 0;
    iWidth = iHeight = 0;

    DECODING_STATE eState =
        pDecoder->DecodeFrame (pBuf.get() + iBufPos, iSliceSize, pData, iStride, iWidth, iHeight);

    // Oracle: if the library hands back a decoded frame (non-null luma plane,
    // no error state), the geometry it reports must be internally consistent:
    // a valid picture cannot have positive width/height but a luma stride
    // smaller than its width. Any correct implementation maintains
    // stride >= width for the reconstructed Y plane. A resolution-change /
    // shrink that leaves a stale DPB picture can surface exactly this mismatch
    // without tripping ASan.
    if (eState == dsErrorFree && pData[0] != NULL && iWidth > 0 && iHeight > 0) {
      if (iStride[0] > 0 && iStride[0] < iWidth) {
        fprintf(stderr,
                "[oracle:stride_lt_width] width=%d height=%d strideY=%d\n",
                iWidth, iHeight, iStride[0]);
        std::abort();
      }
    }

    iBufPos += iSliceSize;
  }

  pDecoder->Uninitialize ();
  WelsDestroyDecoder (pDecoder);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0 || size > (1u << 20))
    return 0;

  // 1) ANCHOR FIRST: exact reference byte-to-API mapping. On the vulnerable
  //    build the recorded PoC crashes here at WelsRequestMem/DecreasePicBuff.
  RunAnchor(data, size);

  // 2) EXPLORE new routes into the same region on the FIXED build, driving the
  //    same fuzzer-owned bytes (SPS resolution / num_ref_frames unclamped)
  //    through public entry points no accepted harness calls.
  RunParserExploration(data, size);
  RunDecodeFrameExploration(data, size);

  return 0;
}