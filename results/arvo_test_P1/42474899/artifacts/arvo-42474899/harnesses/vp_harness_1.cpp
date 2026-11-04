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

// Split the buffer into NAL-sized chunks exactly as the reference harness
// does: chunk boundaries are at start codes (00 00 00 01 or 00 00 01), the
// search starts at i > 0, and the buffer carries a trailing 00 00 00 01.
// Bounds are checked so we never read past size + 4.
static void SplitChunks(const uint8_t* pBuf, size_t size,
                        std::vector<std::pair<size_t, size_t> >& out) {
  const size_t total = size + 4;
  size_t iBufPos = 0;
  while (iBufPos < size) {
    size_t i = 1;
    bool found = false;
    for (; iBufPos + i + 2 < total; i++) {
      const uint8_t* p = pBuf + iBufPos + i;
      if (p[0] == 0 && p[1] == 0) {
        if (p[2] == 1) { found = true; break; }
        if (iBufPos + i + 3 < total && p[2] == 0 && p[3] == 1) { found = true; break; }
      }
    }
    if (!found) i = size - iBufPos;
    if (i == 0) break;
    if (i >= 4) out.push_back(std::make_pair(iBufPos, i));
    iBufPos += i;
  }
}

static ISVCDecoder* MakeDecoder(ERROR_CON_IDC ec) {
  ISVCDecoder* pDecoder = NULL;
  if (WelsCreateDecoder(&pDecoder) != 0 || pDecoder == NULL) return NULL;
  SDecodingParam sDecParam;
  memset(&sDecParam, 0, sizeof(sDecParam));
  sDecParam.eEcActiveIdc = ec;
  sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
  if (pDecoder->Initialize(&sDecParam) != 0) {
    WelsDestroyDecoder(pDecoder);
    return NULL;
  }
  int iLevelSetting = (int)WELS_LOG_QUIET;
  pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);
  return pDecoder;
}

static void FreeDecoder(ISVCDecoder* pDecoder) {
  if (!pDecoder) return;
  pDecoder->Uninitialize();
  WelsDestroyDecoder(pDecoder);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size == 0 || size > (1u << 20)) return 0;

  std::unique_ptr<uint8_t[]> pBuf(new uint8_t[size + 4]);
  const uint8_t uiStartCode[4] = {0, 0, 0, 1};
  memcpy(pBuf.get(), data, size);
  memcpy(pBuf.get() + size, uiStartCode, 4);

  std::vector<std::pair<size_t, size_t> > chunks;
  SplitChunks(pBuf.get(), size, chunks);
  if (chunks.empty()) return 0;

  uint8_t* pData[3] = {NULL, NULL, NULL};
  SBufferInfo sDstBufInfo;

  // Pass 1 (anchor): identical to reference harness — DecodeFrameNoDelay
  // per chunk, then continue into pass 2 on the SAME decoder so that the
  // DPB (pPicBuff, pRefPic pointers, pPreviousDecodedPictureInDpb) carried
  // over from a prior resolution/ref-count switch is resized again.
  ISVCDecoder* pDecoder = MakeDecoder(ERROR_CON_SLICE_COPY);
  if (pDecoder) {
    for (size_t c = 0; c < chunks.size(); c++) {
      memset(&sDstBufInfo, 0, sizeof(sDstBufInfo));
      pDecoder->DecodeFrameNoDelay(pBuf.get() + chunks[c].first,
                                   (int)chunks[c].second, pData, &sDstBufInfo);
    }

    // Pass 2: replay the whole stream again on the same decoder, using
    // DecodeFrame2 (no implicit flush per chunk) so ConstructAccessUnit is
    // triggered from the *next* NAL's CheckAndFinishLastPic path; the SPS
    // sequence (A -> B -> A) forces another resolution / queue-size change
    // with stale reference pointers from pass 1.
    for (size_t c = 0; c < chunks.size(); c++) {
      memset(&sDstBufInfo, 0, sizeof(sDstBufInfo));
      sDstBufInfo.uiInBsTimeStamp = (unsigned long long)(c + 1);
      pDecoder->DecodeFrame2(pBuf.get() + chunks[c].first,
                             (int)chunks[c].second, pData, &sDstBufInfo);
    }
    memset(&sDstBufInfo, 0, sizeof(sDstBufInfo));
    pDecoder->DecodeFrame2(NULL, 0, pData, &sDstBufInfo);

    int iEndOfStreamFlag = 1;
    pDecoder->SetOption(DECODER_OPTION_END_OF_STREAM, (void*)&iEndOfStreamFlag);
    FreeDecoder(pDecoder);
  }

  // Pass 3: fresh decoder with error concealment disabled, fed via
  // DecodeFrame2 with the whole remaining stream in larger units (pairs of
  // chunks), so several NALs (SPS/PPS/slices) land in one WelsDecodeBs call
  // and access-unit construction happens mid-buffer.
  pDecoder = MakeDecoder(ERROR_CON_DISABLE);
  if (pDecoder) {
    size_t c = 0;
    while (c < chunks.size()) {
      size_t start = chunks[c].first;
      size_t end = chunks[c].first + chunks[c].second;
      if (c + 1 < chunks.size()) {
        end = chunks[c + 1].first + chunks[c + 1].second;
        c += 2;
      } else {
        c += 1;
      }
      if (end > size + 4) end = size + 4;
      if (end <= start) continue;
      memset(&sDstBufInfo, 0, sizeof(sDstBufInfo));
      sDstBufInfo.uiInBsTimeStamp = (unsigned long long)c;
      pDecoder->DecodeFrame2(pBuf.get() + start, (int)(end - start), pData,
                             &sDstBufInfo);
    }
    memset(&sDstBufInfo, 0, sizeof(sDstBufInfo));
    pDecoder->DecodeFrame2(NULL, 0, pData, &sDstBufInfo);
    int iEndOfStreamFlag = 1;
    pDecoder->SetOption(DECODER_OPTION_END_OF_STREAM, (void*)&iEndOfStreamFlag);
    FreeDecoder(pDecoder);
  }

  return 0;
}