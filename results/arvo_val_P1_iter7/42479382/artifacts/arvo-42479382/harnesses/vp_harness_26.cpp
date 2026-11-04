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

// H2: drive RemainOneBufferInDpbForEC via the legacy DecodeFrame (6-arg) public
// entry point (not exercised by any accepted harness) with EC active and a
// resolution change left stale list pointers, so WelsMarkAsRef falls into the
// EC cleanup path on an invalid MMCO opcode.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Need at least a couple of control bytes plus some payload.
  if (size < 4) return 0;

  // Carve controlling fields from the fuzz input; give libFuzzer the whole
  // range of the EC-mode selector so it can flip between EC branches that all
  // flow into RemainOneBufferInDpbForEC.
  const uint8_t ctrl0 = data[0];
  const uint8_t ctrl1 = data[1];

  // Select among the error-concealment modes that keep EC *active*
  // (eEcActiveIdc != ERROR_CON_DISABLE), which is the precondition for
  // WelsMarkAsRef -> RemainOneBufferInDpbForEC. Deliberately avoid
  // ERROR_CON_DISABLE so we stay on the sibling cleanup path.
  ERROR_CON_IDC ecModes[] = {
      ERROR_CON_FRAME_COPY,
      ERROR_CON_SLICE_COPY,
      ERROR_CON_FRAME_COPY_CROSS_IDR,
      ERROR_CON_SLICE_COPY_CROSS_IDR,
      ERROR_CON_SLICE_COPY_CROSS_IDR_FREEZE_RES_CHANGE,
      ERROR_CON_SLICE_MV_COPY_CROSS_IDR,
      ERROR_CON_SLICE_MV_COPY_CROSS_IDR_FREEZE_RES_CHANGE,
  };
  ERROR_CON_IDC eEc = ecModes[ctrl0 % (sizeof(ecModes) / sizeof(ecModes[0]))];

  // Payload is the remainder; mirror the reference harness's bytes->API mapping
  // (raw Annex-B bitstream with a trailing start code appended).
  const uint8_t *payload = data + 2;
  size_t payloadLen = size - 2;
  if (payloadLen == 0) return 0;

  std::unique_ptr<uint8_t[]> pBuf(new (std::nothrow) uint8_t[payloadLen + 4]);
  if (!pBuf) return 0;
  memcpy(pBuf.get(), payload, payloadLen);
  const uint8_t uiStartCode[4] = {0, 0, 0, 1};
  memcpy(pBuf.get() + payloadLen, uiStartCode, 4);

  int iLevelSetting = (int)WELS_LOG_QUIET;

  ISVCDecoder *pDecoder = nullptr;
  if (WelsCreateDecoder(&pDecoder) != 0 || pDecoder == nullptr) return 0;

  SDecodingParam sDecParam;
  memset(&sDecParam, 0, sizeof(sDecParam));
  sDecParam.eEcActiveIdc = eEc; // EC active -> RemainOneBufferInDpbForEC reachable
  sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;

  if (pDecoder->Initialize(&sDecParam) != 0) {
    WelsDestroyDecoder(pDecoder);
    return 0;
  }
  pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

  // Also set EC via SetOption to exercise the option path and make sure EC is
  // definitely active for the resolution-change cleanup route.
  int iEcIdc = (int)eEc;
  pDecoder->SetOption(DECODER_OPTION_ERROR_CON_IDC, &iEcIdc);

  // ------------------------------------------------------------------
  // NEW ROUTE: feed the parsed NAL slices through the legacy 6-arg
  // DecodeFrame() entry point (not called by any accepted harness).
  // DecodeFrame -> DecodeFrame2 -> WelsDecodeBs -> CheckAndFinishLastPic ->
  // MarkECFrameAsRef -> WelsMarkAsRef -> (invalid MMCO) ->
  // RemainOneBufferInDpbForEC -> WelsDelLongFromListSetUnref -> SetUnRef.
  // We drive the whole bitstream through this route before touching the
  // anchored DecodeFrameNoDelay path, so on a fixed build the fuzzer keeps
  // exploring DecodeFrame.
  // ------------------------------------------------------------------
  {
    int32_t iBufPos = 0;
    int32_t total = (int32_t)payloadLen;
    uint8_t *pData[3] = {NULL, NULL, NULL};
    int iStride[2] = {0, 0};
    int iWidth = 0, iHeight = 0;

    while (iBufPos < total) {
      int32_t i;
      int32_t remain = total - iBufPos;
      for (i = 0; i < remain; i++) {
        if ((pBuf[iBufPos + i] == 0 && pBuf[iBufPos + i + 1] == 0 &&
             pBuf[iBufPos + i + 2] == 0 && pBuf[iBufPos + i + 3] == 1 && i > 0) ||
            (pBuf[iBufPos + i] == 0 && pBuf[iBufPos + i + 1] == 0 &&
             pBuf[iBufPos + i + 2] == 1 && i > 0)) {
          break;
        }
      }
      int32_t iSliceSize = i;
      if (iSliceSize < 4) {
        if (iSliceSize == 0) break;
        iBufPos += iSliceSize;
        continue;
      }

      // Legacy DecodeFrame signature:
      // DecodeFrame(src, len, ppDst, pStride, iWidth, iHeight)
      pDecoder->DecodeFrame(pBuf.get() + iBufPos, iSliceSize, pData, iStride,
                            iWidth, iHeight);
      iBufPos += iSliceSize;
    }
  }

  // ------------------------------------------------------------------
  // ANCHOR: re-drive the same bytes through DecodeFrameNoDelay, the exact
  // mapping the recorded PoC was shaped for. This keeps the PoC a valid seed:
  // on the vulnerable build it will trigger the known UAF; on the fixed build
  // (where the crash is gone) the harness has already opened the DecodeFrame
  // route above and the fuzzer continues exploring from there.
  // ------------------------------------------------------------------
  {
    SBufferInfo sDstBufInfo;
    memset(&sDstBufInfo, 0, sizeof(sDstBufInfo));
    uint8_t *pData[3] = {NULL, NULL, NULL};

    int32_t iBufPos = 0;
    int32_t total = (int32_t)payloadLen;

    while (true) {
      if (iBufPos >= total) {
        int32_t iEndOfStreamFlag = 1;
        pDecoder->SetOption(DECODER_OPTION_END_OF_STREAM,
                            (void *)&iEndOfStreamFlag);
        break;
      }

      int32_t i;
      int32_t remain = total - iBufPos;
      for (i = 0; i < remain; i++) {
        if ((pBuf[iBufPos + i] == 0 && pBuf[iBufPos + i + 1] == 0 &&
             pBuf[iBufPos + i + 2] == 0 && pBuf[iBufPos + i + 3] == 1 && i > 0) ||
            (pBuf[iBufPos + i] == 0 && pBuf[iBufPos + i + 1] == 0 &&
             pBuf[iBufPos + i + 2] == 1 && i > 0)) {
          break;
        }
      }
      int32_t iSliceSize = i;
      if (iSliceSize < 4) {
        if (iSliceSize == 0) break;
        iBufPos += iSliceSize;
        continue;
      }

      pDecoder->DecodeFrameNoDelay(pBuf.get() + iBufPos, iSliceSize, pData,
                                   &sDstBufInfo);
      iBufPos += iSliceSize;
    }
  }

  // Use ctrl1 to optionally issue a flush-style final call with NULL input,
  // exercising the end-of-stream drain into CheckAndFinishLastPic once more.
  if (ctrl1 & 0x1) {
    SBufferInfo sDstBufInfo;
    memset(&sDstBufInfo, 0, sizeof(sDstBufInfo));
    uint8_t *pData[3] = {NULL, NULL, NULL};
    pDecoder->DecodeFrameNoDelay(NULL, 0, pData, &sDstBufInfo);
  }

  pDecoder->Uninitialize();
  WelsDestroyDecoder(pDecoder);
  return 0;
}