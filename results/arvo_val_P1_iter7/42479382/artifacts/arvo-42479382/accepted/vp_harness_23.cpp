// H6 sibling harness: open a NEW public route into WelsMarkAsRef via the
// non-EC decode path (ERROR_CON_DISABLE) using DecodeFrame (the legacy
// width/height API) — an entry point no accepted harness calls — while
// still feeding the PoC bytes through the API exactly as the reference
// harness does so the recorded PoC can reach the touched region.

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

// Split the fuzz bytes into NAL-ish slices exactly the way the reference
// harness does, but drive them through the legacy DecodeFrame() entry point
// with ERROR_CON_DISABLE so WelsMarkAsRef is reached on the normal
// (non-EC) decode path -- a different route into the crashing region.
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  // Carve one control byte to steer the error-concealment mode so the
  // fuzzer can explore both the EC and the non-EC marking branches of
  // WelsMarkAsRef (the assigned H6 route wants the non-EC branch).
  // Give libFuzzer the whole range; do not clamp to "safe".
  uint8_t ctrl = data[0];
  ERROR_CON_IDC ecMode;
  switch (ctrl & 0x03) {
    case 0: ecMode = ERROR_CON_DISABLE;             break; // H6: non-EC path
    case 1: ecMode = ERROR_CON_FRAME_COPY;          break;
    case 2: ecMode = ERROR_CON_SLICE_COPY;          break;
    default: ecMode = ERROR_CON_SLICE_MV_COPY_CROSS_IDR; break;
  }

  // Keep the PoC byte->API mapping identical to the reference harness:
  // copy the whole buffer and append a trailing start code, then slice on
  // 00 00 00 01 / 00 00 01 boundaries. We do NOT consume the control byte
  // from the payload so the recorded PoC still reaches the decoder intact.
  std::unique_ptr<uint8_t[]> pBuf(new uint8_t[size + 4]);
  memcpy(pBuf.get(), data, size);
  uint8_t uiStartCode[4] = {0, 0, 0, 1};
  memcpy(pBuf.get() + size, &uiStartCode[0], 4);

  ISVCDecoder *pDecoder = nullptr;
  if (WelsCreateDecoder(&pDecoder) != 0 || pDecoder == nullptr)
    return 0;

  SDecodingParam sDecParam;
  memset(&sDecParam, 0, sizeof(sDecParam));
  sDecParam.eEcActiveIdc = ecMode;
  sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;

  if (pDecoder->Initialize(&sDecParam) != 0) {
    WelsDestroyDecoder(pDecoder);
    return 0;
  }

  int iLevelSetting = (int) WELS_LOG_QUIET;
  pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

  // Legacy DecodeFrame() output plumbing -- distinct public entry point
  // (not DecodeFrameNoDelay / DecodeFrame2) into WelsDecodeBs.
  uint8_t *pData[3] = {nullptr, nullptr, nullptr};
  int iStride[2] = {0, 0};
  int iWidth = 0;
  int iHeight = 0;

  int32_t iBufPos = 0;
  int32_t iTotal = (int32_t)size;

  while (true) {
    if (iBufPos >= iTotal) {
      int32_t iEndOfStreamFlag = 1;
      pDecoder->SetOption(DECODER_OPTION_END_OF_STREAM, (void*)&iEndOfStreamFlag);
      break;
    }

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

    // Drive each NAL through the legacy DecodeFrame() route -> WelsDecodeBs
    // -> CheckAndFinishLastPic -> DecodeCurrentAccessUnit -> WelsMarkAsRef.
    // A resolution change across SPS NALs reallocates the DPB; the
    // subsequent reference-marking (MMCO / SET_MAX_LONG scan) then touches
    // stale SPicture pointers -- the H6 UAF site.
    pDecoder->DecodeFrame(pBuf.get() + iBufPos, iSliceSize,
                          pData, iStride, iWidth, iHeight);
    iBufPos += iSliceSize;
  }

  // Flush trailing picture through the same legacy entry point.
  pDecoder->DecodeFrame(nullptr, 0, pData, iStride, iWidth, iHeight);

  pDecoder->Uninitialize();
  WelsDestroyDecoder(pDecoder);
  return 0;
}