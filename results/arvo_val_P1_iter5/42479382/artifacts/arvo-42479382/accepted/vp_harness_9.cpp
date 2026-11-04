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

// Route: same NAL splitting as the reference harness (so the recorded PoC stays
// a valid seed), but every decoded NAL is followed by FlushFrame() which drains
// the reorder/output queue, and every emitted picture is fully read back so that
// a picture buffer freed by a resolution change (the root cause of the known
// UAF: SyncPictureResolutionExt -> WelsRequestMem -> DestroyPicBuff while the
// ref lists / output still point to old pictures) is detected on the OUTPUT side
// as well, not only inside SetUnRef.

static volatile uint32_t g_sink = 0;

static void CheckOutput(const char* where, uint8_t** pData, const SBufferInfo& info) {
  if (info.iBufferStatus != 1)
    return;
  const SSysMEMBuffer& sb = info.UsrData.sSystemBuffer;
  if (pData[0] == NULL || pData[1] == NULL || pData[2] == NULL) {
    fprintf(stderr, "[oracle:null-plane] %s: iBufferStatus==1 but plane pointer NULL\n", where);
    std::abort();
  }
  if (sb.iWidth <= 0 || sb.iHeight <= 0 || sb.iStride[0] < sb.iWidth || sb.iStride[1] < (sb.iWidth + 1) / 2) {
    fprintf(stderr, "[oracle:bad-geometry] %s: w=%d h=%d s0=%d s1=%d\n", where, sb.iWidth, sb.iHeight,
            sb.iStride[0], sb.iStride[1]);
    std::abort();
  }
  uint32_t acc = 0;
  for (int y = 0; y < sb.iHeight; ++y) {
    const uint8_t* row = pData[0] + (size_t)y * sb.iStride[0];
    acc += row[0] + row[sb.iWidth - 1];
  }
  int cw = (sb.iWidth + 1) / 2, ch = (sb.iHeight + 1) / 2;
  for (int y = 0; y < ch; ++y) {
    const uint8_t* ru = pData[1] + (size_t)y * sb.iStride[1];
    const uint8_t* rv = pData[2] + (size_t)y * sb.iStride[1];
    acc += ru[0] + ru[cw - 1] + rv[0] + rv[cw - 1];
  }
  g_sink += acc;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size == 0 || size > (1u << 20))
    return 0;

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

  sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;

  if (WelsCreateDecoder(&pDecoder) != 0 || pDecoder == NULL)
    return 0;
  if (pDecoder->Initialize(&sDecParam) != 0) {
    WelsDestroyDecoder(pDecoder);
    return 0;
  }
  pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

  const int32_t total = (int32_t)size;
  int32_t iBufPos = 0;
  while (iBufPos < total) {
    int32_t i;
    int32_t remain = total - iBufPos;
    for (i = 0; i < remain; i++) {
      const uint8_t* p = pBuf.get() + iBufPos + i;
      // p[0..3] always within size+4 since iBufPos+i < size
      if (i > 0 && p[0] == 0 && p[1] == 0 &&
          ((p[2] == 0 && p[3] == 1) || p[2] == 1)) {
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
    memset(&sDstBufInfo, 0, sizeof(SBufferInfo));
    pDecoder->DecodeFrameNoDelay(pBuf.get() + iBufPos, iSliceSize, pData, &sDstBufInfo);
    CheckOutput("DecodeFrameNoDelay", pData, sDstBufInfo);

    // New route: drain the reorder / output queue after each NAL.
    pData[0] = pData[1] = pData[2] = NULL;
    memset(&sDstBufInfo, 0, sizeof(SBufferInfo));
    pDecoder->FlushFrame(pData, &sDstBufInfo);
    CheckOutput("FlushFrame", pData, sDstBufInfo);

    iBufPos += iSliceSize;
  }

  int32_t iEndOfStreamFlag = 1;
  pDecoder->SetOption(DECODER_OPTION_END_OF_STREAM, (void*)&iEndOfStreamFlag);

  // Drain whatever remains after end of stream.
  for (int k = 0; k < 32; ++k) {
    pData[0] = pData[1] = pData[2] = NULL;
    memset(&sDstBufInfo, 0, sizeof(SBufferInfo));
    pDecoder->FlushFrame(pData, &sDstBufInfo);
    if (sDstBufInfo.iBufferStatus != 1)
      break;
    CheckOutput("FlushFrame-eos", pData, sDstBufInfo);
  }

  pDecoder->Uninitialize();
  WelsDestroyDecoder(pDecoder);
  return 0;
}