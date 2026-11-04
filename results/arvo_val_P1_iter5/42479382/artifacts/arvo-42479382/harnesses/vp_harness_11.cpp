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

// Route: same NAL slicing as the reference harness, but each slice is first
// pushed through ISVCDecoder::DecodeFrameEx (an entry point no accepted harness
// uses), then through DecodeFrameNoDelay (the anchored path into
// CheckAndFinishLastPic -> MarkECFrameAsRef -> WelsMarkAsRef -> MMCO -> SetUnRef).
// Oracles check output-buffer consistency and version-API agreement, which hold
// for any correct implementation.

static void CheckOutput(const SBufferInfo& info, uint8_t* const* pData) {
  if (info.iBufferStatus != 1) return;
  const SSysMEMBuffer& sb = info.UsrData.sSystemBuffer;
  if (sb.iWidth <= 0 || sb.iHeight <= 0) {
    fprintf(stderr, "[oracle:out-dims] frame output with non-positive dims %d x %d\n",
            sb.iWidth, sb.iHeight);
    std::abort();
  }
  if (pData[0] == NULL || pData[1] == NULL || pData[2] == NULL) {
    fprintf(stderr, "[oracle:out-planes] frame output with NULL plane pointer\n");
    std::abort();
  }
  if (sb.iStride[0] < sb.iWidth || sb.iStride[1] < (sb.iWidth + 1) / 2) {
    fprintf(stderr, "[oracle:out-stride] stride %d/%d smaller than width %d\n",
            sb.iStride[0], sb.iStride[1], sb.iWidth);
    std::abort();
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0) return 0;

  // Version oracle: the two version entry points must agree.
  {
    OpenH264Version v1 = WelsGetCodecVersion();
    OpenH264Version v2;
    memset(&v2, 0, sizeof(v2));
    WelsGetCodecVersionEx(&v2);
    if (v1.uMajor != v2.uMajor || v1.uMinor != v2.uMinor ||
        v1.uRevision != v2.uRevision || v1.uReserved != v2.uReserved) {
      fprintf(stderr, "[oracle:version] WelsGetCodecVersion != WelsGetCodecVersionEx\n");
      std::abort();
    }
  }

  int iLevelSetting = (int) WELS_LOG_QUIET;
  ISVCDecoder *pDecoder = NULL;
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

  if (WelsCreateDecoder(&pDecoder) != 0 || pDecoder == NULL) return 0;
  pDecoder->Initialize(&sDecParam);
  pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

  // Scratch output for DecodeFrameEx.
  static uint8_t exDst[64];

  size_t iBufPos = 0;
  while (1) {
    if (iBufPos >= size) {
      int32_t iEndOfStreamFlag = 1;
      pDecoder->SetOption(DECODER_OPTION_END_OF_STREAM, (void*)&iEndOfStreamFlag);
      break;
    }

    size_t remain = size - iBufPos;
    size_t i;
    for (i = 0; i < remain; i++) {
      const uint8_t* p = pBuf.get() + iBufPos + i;
      if ((p[0] == 0 && p[1] == 0 && p[2] == 0 && p[3] == 1 && i > 0) ||
          (p[0] == 0 && p[1] == 0 && p[2] == 1 && i > 0)) {
        break;
      }
    }
    size_t iSliceSize = i;
    if (iSliceSize < 4) {
      if (iSliceSize == 0) break;
      iBufPos += iSliceSize;
      continue;
    }

    // New route: DecodeFrameEx on the same slice before the anchored call.
    {
      int iDstLen = (int)sizeof(exDst);
      int iW = 0, iH = 0, iColor = 0;
      pDecoder->DecodeFrameEx(pBuf.get() + iBufPos, (int)iSliceSize, exDst,
                              16, iDstLen, iW, iH, iColor);
    }

    pData[0] = pData[1] = pData[2] = NULL;
    pDecoder->DecodeFrameNoDelay(pBuf.get() + iBufPos, (int)iSliceSize, pData, &sDstBufInfo);
    CheckOutput(sDstBufInfo, pData);
    iBufPos += iSliceSize;
  }

  pDecoder->Uninitialize();
  WelsDestroyDecoder(pDecoder);
  return 0;
}