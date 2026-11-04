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

// Split exactly like the reference harness: a new NAL starts at a 00 00 00 01
// or 00 00 01 found at offset i>0; segments shorter than 4 bytes are skipped.
static void SplitNals(const uint8_t* pBuf, size_t size,
                      std::vector<std::pair<size_t, size_t> >& out) {
  size_t iBufPos = 0;
  while (iBufPos < size) {
    size_t limit = size - iBufPos;  // appended start code sits at offset 'limit'
    size_t i;
    for (i = 1; i <= limit; i++) {
      const uint8_t* p = pBuf + iBufPos + i;
      if ((p[0] == 0 && p[1] == 0 && p[2] == 0 && p[3] == 1) ||
          (p[0] == 0 && p[1] == 0 && p[2] == 1)) {
        break;
      }
    }
    if (i > limit) i = limit;
    if (i == 0) break;
    if (i >= 4) out.push_back(std::make_pair(iBufPos, i));
    iBufPos += i;
  }
}

static void CheckOutput(const char* tag, int rv, uint8_t** pData, const SBufferInfo& info) {
  (void)rv;
  if (info.iBufferStatus == 1) {
    const SSysMEMBuffer& s = info.UsrData.sSystemBuffer;
    if (pData[0] == NULL || pData[1] == NULL || pData[2] == NULL) {
      fprintf(stderr, "[oracle:%s-null-plane] frame ready but plane pointer NULL\n", tag);
      abort();
    }
    if (s.iWidth <= 0 || s.iHeight <= 0 || s.iStride[0] < s.iWidth) {
      fprintf(stderr, "[oracle:%s-bad-geom] w=%d h=%d stride=%d\n", tag, s.iWidth,
              s.iHeight, s.iStride[0]);
      abort();
    }
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0 || size > (1u << 22)) return 0;

  int iLevelSetting = (int) WELS_LOG_QUIET;
  std::unique_ptr<uint8_t[]> pBuf(new uint8_t[size + 4]);
  uint8_t uiStartCode[4] = {0, 0, 0, 1};
  memcpy(pBuf.get(), data, size);
  memcpy(pBuf.get() + size, &uiStartCode[0], 4);

  std::vector<std::pair<size_t, size_t> > nals;
  SplitNals(pBuf.get(), size, nals);

  OpenH264Version ver;
  memset(&ver, 0, sizeof(ver));
  WelsGetCodecVersionEx(&ver);

  // ---- Pass 1: new route. EC disabled at start (non-EC WelsMarkAsRef path via
  // DecodeCurrentAccessUnit / SlidingWindow / MMCO), switched to frame-copy EC
  // mid-stream, decoded with DecodeFrame2 directly plus explicit flush.
  {
    ISVCDecoder* pDec = NULL;
    if (WelsCreateDecoder(&pDec) == 0 && pDec) {
      SDecodingParam sParam;
      memset(&sParam, 0, sizeof(sParam));
      sParam.eEcActiveIdc = ERROR_CON_DISABLE;
      sParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
      if (pDec->Initialize(&sParam) == 0) {
        pDec->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);
        size_t half = nals.size() / 2;
        for (size_t k = 0; k < nals.size(); k++) {
          if (k == half) {
            int ec = (int) ERROR_CON_FRAME_COPY_CROSS_IDR;
            pDec->SetOption(DECODER_OPTION_ERROR_CON_IDC, &ec);
          }
          uint8_t* pData[3] = {NULL, NULL, NULL};
          SBufferInfo sInfo;
          memset(&sInfo, 0, sizeof(sInfo));
          int rv = pDec->DecodeFrame2(pBuf.get() + nals[k].first, (int) nals[k].second,
                                      pData, &sInfo);
          CheckOutput("p1", rv, pData, sInfo);
        }
        uint8_t* pData[3] = {NULL, NULL, NULL};
        SBufferInfo sInfo;
        memset(&sInfo, 0, sizeof(sInfo));
        int rv = pDec->DecodeFrame2(NULL, 0, pData, &sInfo);
        CheckOutput("p1-flush", rv, pData, sInfo);
        int eos = 1;
        pDec->SetOption(DECODER_OPTION_END_OF_STREAM, &eos);
        pDec->Uninitialize();
      }
      WelsDestroyDecoder(pDec);
    }
  }

  // ---- Pass 2: anchor, identical mapping to the reference harness.
  {
    ISVCDecoder* pDecoder = NULL;
    SDecodingParam sDecParam;
    memset(&sDecParam, 0, sizeof(sDecParam));
    sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
    sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
    if (WelsCreateDecoder(&pDecoder) != 0 || !pDecoder) return 0;
    pDecoder->Initialize(&sDecParam);
    pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

    SBufferInfo sDstBufInfo;
    memset(&sDstBufInfo, 0, sizeof(SBufferInfo));
    for (size_t k = 0; k < nals.size(); k++) {
      uint8_t* pData[3] = {NULL, NULL, NULL};
      int rv = pDecoder->DecodeFrameNoDelay(pBuf.get() + nals[k].first, (int) nals[k].second,
                                            pData, &sDstBufInfo);
      CheckOutput("p2", rv, pData, sDstBufInfo);
    }
    int32_t iEndOfStreamFlag = 1;
    pDecoder->SetOption(DECODER_OPTION_END_OF_STREAM, (void*) &iEndOfStreamFlag);
    pDecoder->Uninitialize();
    WelsDestroyDecoder(pDecoder);
  }
  return 0;
}