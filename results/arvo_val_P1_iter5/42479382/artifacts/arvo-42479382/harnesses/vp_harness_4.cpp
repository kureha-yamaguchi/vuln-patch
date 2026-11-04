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

#include <vector>
#include <utility>

// Split exactly like the reference harness does (buffer = data + 00 00 00 01).
static void SplitNals(const uint8_t* pBuf, size_t size,
                      std::vector<std::pair<int32_t, int32_t> >& out) {
  int32_t iBufPos = 0;
  while ((size_t)iBufPos < size) {
    int32_t i;
    for (i = 0; (size_t)i < size; i++) {
      if ((pBuf[iBufPos + i] == 0 && pBuf[iBufPos + i + 1] == 0 && pBuf[iBufPos + i + 2] == 0 &&
           pBuf[iBufPos + i + 3] == 1 && i > 0) ||
          (pBuf[iBufPos + i] == 0 && pBuf[iBufPos + i + 1] == 0 && pBuf[iBufPos + i + 2] == 1 && i > 0)) {
        break;
      }
    }
    int32_t iSliceSize = i;
    if (iSliceSize < 4) {
      if (iSliceSize == 0) return;
      iBufPos += iSliceSize;
      continue;
    }
    out.push_back(std::make_pair(iBufPos, iSliceSize));
    iBufPos += iSliceSize;
  }
}

static void CheckOutput(const SBufferInfo& info, uint8_t** pData) {
  if (info.iBufferStatus != 1) return;
  const SSysMEMBuffer& sb = info.UsrData.sSystemBuffer;
  if (pData[0] == NULL || pData[1] == NULL || pData[2] == NULL) {
    fprintf(stderr, "[oracle:null-plane] iBufferStatus==1 but output plane is NULL\n");
    std::abort();
  }
  if (sb.iWidth <= 0 || sb.iHeight <= 0) {
    fprintf(stderr, "[oracle:bad-dims] output %dx%d\n", sb.iWidth, sb.iHeight);
    std::abort();
  }
  if (sb.iStride[0] < sb.iWidth || sb.iStride[1] < (sb.iWidth + 1) / 2) {
    fprintf(stderr, "[oracle:bad-stride] w=%d strides=%d/%d\n", sb.iWidth, sb.iStride[0], sb.iStride[1]);
    std::abort();
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size == 0) return 0;
  int iLevelSetting = (int)WELS_LOG_QUIET;
  ISVCDecoder* pDecoder = NULL;
  SDecodingParam sDecParam;
  memset(&sDecParam, 0, sizeof(sDecParam));
  SBufferInfo sDstBufInfo;
  std::unique_ptr<uint8_t[]> pBuf(new uint8_t[size + 4]);
  uint8_t* pData[3] = {NULL, NULL, NULL};
  uint8_t uiStartCode[4] = {0, 0, 0, 1};

  memcpy(pBuf.get(), data, size);
  memcpy(pBuf.get() + size, &uiStartCode[0], 4);
  memset(&sDstBufInfo, 0, sizeof(SBufferInfo));

  // New route: query the library's decoder capability before decoding.
  SDecoderCapability sCap;
  memset(&sCap, 0, sizeof(sCap));
  int iCapRet = WelsGetDecoderCapability(&sCap);
  if (iCapRet == 0 && sCap.iMaxDpb < 0) {
    fprintf(stderr, "[oracle:cap] negative max DPB %d\n", sCap.iMaxDpb);
    std::abort();
  }

  std::vector<std::pair<int32_t, int32_t> > nals;
  SplitNals(pBuf.get(), size, nals);

  sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;

  if (WelsCreateDecoder(&pDecoder) != 0 || pDecoder == NULL) return 0;
  pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);
  if (pDecoder->Initialize(&sDecParam) != 0) {
    WelsDestroyDecoder(pDecoder);
    return 0;
  }
  pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

  // Pass 1: anchored path (same byte->API mapping as the reference harness).
  for (size_t n = 0; n < nals.size(); n++) {
    pDecoder->DecodeFrameNoDelay(pBuf.get() + nals[n].first, nals[n].second, pData, &sDstBufInfo);
    CheckOutput(sDstBufInfo, pData);
  }

  // Pass 2: re-entrant use of the same decoder (stale DPB / long-term refs
  // from pass 1) under a different error-concealment mode, decoding NAL by NAL
  // with deferred AU completion (DecodeFrame2) so MMCO/EC marking runs from the
  // AU-boundary path with leftover reference state.
  int iEc = (int)(data[size / 2] % 8);
  if (iEc == (int)ERROR_CON_DISABLE) iEc = (int)ERROR_CON_SLICE_MV_COPY_CROSS_IDR;
  pDecoder->SetOption(DECODER_OPTION_ERROR_CON_IDC, &iEc);
  for (size_t n = 0; n < nals.size(); n++) {
    memset(&sDstBufInfo, 0, sizeof(sDstBufInfo));
    pDecoder->DecodeFrame2(pBuf.get() + nals[n].first, nals[n].second, pData, &sDstBufInfo);
    CheckOutput(sDstBufInfo, pData);
  }
  memset(&sDstBufInfo, 0, sizeof(sDstBufInfo));
  pDecoder->DecodeFrame2(NULL, 0, pData, &sDstBufInfo);
  CheckOutput(sDstBufInfo, pData);

  int iEndOfStreamFlag = 1;
  pDecoder->SetOption(DECODER_OPTION_END_OF_STREAM, (void*)&iEndOfStreamFlag);

  pDecoder->Uninitialize();
  WelsDestroyDecoder(pDecoder);
  return 0;
}