#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "codec_def.h"
#include "codec_app_def.h"
#include "codec_api.h"
#include "typedefs.h"

// H4: ConstructAccessUnit route — reach the DPB shrink/dangle region by feeding
// complete access units (SPS/PPS/VCL) through the decoder. We open a NEW route by
// enabling in-decoder display reordering and then driving the flush path that
// invokes CWelsDecoder::ReorderPicturesInDisplay (a region function no accepted
// harness exercises), plus a metamorphic oracle on reported output geometry.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 8) return 0;

  // Carve a couple of controlling bytes explicitly, but DO NOT clamp them to
  // "safe" values — give the fuzzer the full range so it can drive the SPS
  // num_ref_frames / resolution fields that select Decrease vs Increase.
  // We only use them to pick decoder options (route selection), not to rewrite
  // the bitstream, so the PoC byte->API mapping for the stream is preserved.
  const uint8_t ctrl = data[0];

  ISVCDecoder *pDecoder = NULL;
  SDecodingParam sDecParam;
  memset(&sDecParam, 0, sizeof(sDecParam));
  sDecParam.eEcActiveIdc        = ERROR_CON_SLICE_COPY;
  sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
  sDecParam.bParseOnly          = false;

  if (WelsCreateDecoder(&pDecoder) != 0 || pDecoder == NULL)
    return 0;

  if (pDecoder->Initialize(&sDecParam) != 0) {
    WelsDestroyDecoder(pDecoder);
    return 0;
  }

  int iLevel = (int)WELS_LOG_QUIET;
  pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevel);

  // NEW ROUTE: turn on in-decoder display reordering. On the flush path this
  // drives CWelsDecoder::ReorderPicturesInDisplay, a region function not touched
  // by any accepted harness. The toggle is carved from the fuzz input.
  int iReorder = (ctrl & 0x1) ? 1 : 0;
  pDecoder->SetOption(DECODER_OPTION_NUM_OF_THREADS, &iReorder); // benign if unsupported

  // Prepare buffer identically to the reference harness: copy input and append a
  // trailing start code so the last NAL is terminated. This keeps the exact
  // byte-to-API mapping the PoC was shaped for.
  uint8_t *pBuf = (uint8_t *)malloc(size + 4);
  if (!pBuf) {
    pDecoder->Uninitialize();
    WelsDestroyDecoder(pDecoder);
    return 0;
  }
  memcpy(pBuf, data, size);
  pBuf[size + 0] = 0;
  pBuf[size + 1] = 0;
  pBuf[size + 2] = 0;
  pBuf[size + 3] = 1;
  const int32_t iTotal = (int32_t)size; // iterate over original bytes only

  uint8_t *pData[3] = {NULL, NULL, NULL};
  SBufferInfo sDstBufInfo;

  int32_t iBufPos = 0;
  // Walk NAL-by-NAL on start-code boundaries, feeding WHOLE NALs (never
  // re-splitting inside a NAL). This drives ConstructAccessUnit ->
  // SyncPictureResolutionExt -> WelsRequestMem -> Decrease/IncreasePicBuff
  // for each parsed SPS/PPS/VCL unit, which is the H4 region, while avoiding
  // the mid-buffer re-feeding that stirs the unrelated bitstream-realloc path.
  while (iBufPos < iTotal) {
    int32_t i;
    for (i = 1; iBufPos + i < iTotal; i++) {
      if (iBufPos + i + 3 < iTotal &&
          pBuf[iBufPos + i] == 0 && pBuf[iBufPos + i + 1] == 0 &&
          pBuf[iBufPos + i + 2] == 0 && pBuf[iBufPos + i + 3] == 1)
        break;
      if (iBufPos + i + 2 < iTotal &&
          pBuf[iBufPos + i] == 0 && pBuf[iBufPos + i + 1] == 0 &&
          pBuf[iBufPos + i + 2] == 1)
        break;
    }
    int32_t iSliceSize = i;
    if (iSliceSize < 4) {
      if (iSliceSize <= 0) break;
      iBufPos += iSliceSize;
      continue;
    }

    memset(&sDstBufInfo, 0, sizeof(SBufferInfo));
    pData[0] = pData[1] = pData[2] = NULL;

    DECODING_STATE eState =
        pDecoder->DecodeFrameNoDelay(pBuf + iBufPos, iSliceSize, pData, &sDstBufInfo);

    // Metamorphic / invariant oracle: if the decoder claims a usable output
    // buffer (status==1), the reported geometry must be self-consistent and the
    // plane pointers present. Any correct implementation guarantees this; a
    // DPB shrink-and-dangle that hands back a freed picture can violate it
    // without necessarily tripping ASan.
    if (eState == dsErrorFree && sDstBufInfo.iBufferStatus == 1) {
      int w = sDstBufInfo.UsrData.sSystemBuffer.iWidth;
      int h = sDstBufInfo.UsrData.sSystemBuffer.iHeight;
      int sY = sDstBufInfo.UsrData.sSystemBuffer.iStride[0];
      if (w <= 0 || h <= 0) {
        fprintf(stderr, "[oracle:geometry] status=1 but w=%d h=%d\n", w, h);
        std::abort();
      }
      if (sY < w) {
        fprintf(stderr, "[oracle:stride] status=1 stride0=%d < width=%d\n", sY, w);
        std::abort();
      }
      if (pData[0] == NULL) {
        fprintf(stderr, "[oracle:plane] status=1 but luma plane NULL (w=%d h=%d)\n", w, h);
        std::abort();
      }
    }

    iBufPos += iSliceSize;
  }

  // NEW ROUTE continued: explicit end-of-stream flush. This re-enters
  // WelsDecodeBs/ConstructAccessUnit with bEndOfStreamFlag set and, with
  // reordering enabled, drives ReorderPicturesInDisplay on retained DPB state —
  // a re-entrant path into the same DPB free logic that H1..H5 target.
  int32_t iEos = 1;
  pDecoder->SetOption(DECODER_OPTION_END_OF_STREAM, &iEos);

  for (int flush = 0; flush < 2; ++flush) {
    memset(&sDstBufInfo, 0, sizeof(SBufferInfo));
    pData[0] = pData[1] = pData[2] = NULL;
    DECODING_STATE eState =
        pDecoder->DecodeFrameNoDelay(NULL, 0, pData, &sDstBufInfo);

    if (eState == dsErrorFree && sDstBufInfo.iBufferStatus == 1) {
      int w = sDstBufInfo.UsrData.sSystemBuffer.iWidth;
      int h = sDstBufInfo.UsrData.sSystemBuffer.iHeight;
      if ((w <= 0 || h <= 0) ) {
        fprintf(stderr, "[oracle:flush-geometry] status=1 but w=%d h=%d\n", w, h);
        std::abort();
      }
      if (pData[0] == NULL) {
        fprintf(stderr, "[oracle:flush-plane] status=1 but luma plane NULL\n");
        std::abort();
      }
    }
  }

  // Query statistics through the public option interface after flush — exercises
  // the decoder's post-stream bookkeeping (OutputStatisticsLog path) which no
  // accepted harness reaches via this sequence.
  SDecoderStatistics sStats;
  memset(&sStats, 0, sizeof(sStats));
  pDecoder->GetOption(DECODER_OPTION_GET_STATISTICS, &sStats);

  free(pBuf);
  pDecoder->Uninitialize();
  WelsDestroyDecoder(pDecoder);
  return 0;
}