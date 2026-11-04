#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "codec_def.h"
#include "codec_app_def.h"
#include "codec_api.h"
#include "read_config.h"
#include "typedefs.h"
#include "measure_time.h"

// H2 route into the reference-marking region:
//   CWelsDecoder::DecodeFrame (the legacy stride/width/height public entry,
//   NOT DecodeFrame2/DecodeFrameNoDelay/DecodeParser) -> DecodeFrame2 -> WelsDecodeBs
//   -> CheckAndFinishLastPic -> MarkECFrameAsRef -> WelsMarkAsRef -> MMCO (error)
//   -> RemainOneBufferInDpbForEC -> WelsDelLongFromListSetUnref -> SetUnRef.
//
// This harness drives the same bytes through the DecodeFrame() entry point
// (not called by any accepted harness) and exercises a distinct error-concealment
// option (ERROR_CON_FRAME_COPY_CROSS_IDR, not ERROR_CON_SLICE_COPY) so the EC
// cleanup path RemainOneBufferInDpbForEC is reached under a different EC mode than
// the recorded-PoC route. We also drive each NAL through DecodeFrame then
// re-feed via the flush call, so a resolution change between frames can leave
// stale reference-list pointers that the EC path dereferences.

static ISVCDecoder* g_pDecoder = nullptr;

static int EcModeFromByte(uint8_t b) {
  switch (b & 0x3) {
    case 0:  return ERROR_CON_FRAME_COPY_CROSS_IDR;
    case 1:  return ERROR_CON_SLICE_COPY_CROSS_IDR;
    case 2:  return ERROR_CON_FRAME_COPY;
    default: return ERROR_CON_SLICE_COPY;
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 1) return 0;

  // Initialise the decoder once.
  if (g_pDecoder == nullptr) {
    SDecodingParam sDecParam;
    memset(&sDecParam, 0, sizeof(sDecParam));
    sDecParam.eEcActiveIdc = (ERROR_CON_IDC)ERROR_CON_FRAME_COPY_CROSS_IDR;
    sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;

    if (WelsCreateDecoder(&g_pDecoder) != 0 || g_pDecoder == nullptr)
      return 0;
    if (g_pDecoder->Initialize(&sDecParam) != 0) {
      WelsDestroyDecoder(g_pDecoder);
      g_pDecoder = nullptr;
      return 0;
    }
    int iLevel = (int)WELS_LOG_QUIET;
    g_pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevel);
  }

  // Carve one control byte that selects the EC mode the decoder uses for this
  // input, then re-apply it so that the EC cleanup path (RemainOneBufferInDpbForEC)
  // can be reached under a mode different from the recorded PoC's route.
  int iEcMode = EcModeFromByte(data[0]);
  g_pDecoder->SetOption(DECODER_OPTION_ERROR_CON_IDC, &iEcMode);

  const uint8_t* payload = data + 1;
  size_t payloadLen = size - 1;

  // Append a trailing start code so the last NAL is delimited, exactly like the
  // reference harness does (keeps the recorded PoC a valid seed).
  uint8_t* pBuf = (uint8_t*)malloc(payloadLen + 4);
  if (!pBuf) return 0;
  if (payloadLen) memcpy(pBuf, payload, payloadLen);
  pBuf[payloadLen + 0] = 0;
  pBuf[payloadLen + 1] = 0;
  pBuf[payloadLen + 2] = 0;
  pBuf[payloadLen + 3] = 1;
  size_t bufLen = payloadLen + 4;

  // Legacy DecodeFrame() entry point: it hands bytes to DecodeFrame2 the same way
  // but through a different public API than DecodeFrameNoDelay / DecodeParser.
  unsigned char* pData[3] = {nullptr, nullptr, nullptr};
  int iStride[2] = {0, 0};
  int iWidth = 0;
  int iHeight = 0;

  // Split on Annex-B start codes and feed NAL-by-NAL via DecodeFrame, mirroring
  // the reference harness's framing (so the PoC bytes map the same way) but using
  // the uncovered DecodeFrame route.
  size_t pos = 0;
  while (pos < bufLen) {
    size_t i = pos;
    size_t nalLen = bufLen - pos;
    for (i = pos + 1; i + 3 < bufLen; i++) {
      if (pBuf[i] == 0 && pBuf[i + 1] == 0 && pBuf[i + 2] == 0 && pBuf[i + 3] == 1) {
        nalLen = i - pos;
        break;
      }
      if (pBuf[i] == 0 && pBuf[i + 1] == 0 && pBuf[i + 2] == 1) {
        nalLen = i - pos;
        break;
      }
    }
    if (nalLen < 1) {
      pos += 1;
      continue;
    }

    pData[0] = pData[1] = pData[2] = nullptr;
    g_pDecoder->DecodeFrame(pBuf + pos, (int)nalLen, pData, iStride, iWidth, iHeight);

    pos += nalLen;
    if (nalLen == 0) break;
  }

  // Flush remaining frames through the same legacy entry (NULL/0 terminates the AU
  // and drives CheckAndFinishLastPic / error-concealment marking once more).
  pData[0] = pData[1] = pData[2] = nullptr;
  g_pDecoder->DecodeFrame(nullptr, 0, pData, iStride, iWidth, iHeight);

  int iEos = 1;
  g_pDecoder->SetOption(DECODER_OPTION_END_OF_STREAM, &iEos);

  free(pBuf);
  return 0;
}