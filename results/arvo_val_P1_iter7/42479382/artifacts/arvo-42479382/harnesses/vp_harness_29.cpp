// Variant-analysis harness for H2: RemainOneBufferInDpbForEC / SetUnRef UAF.
//
// New route requirement: the accepted set already drives the crash through
// DecodeFrameNoDelay / DecodeFrame2 with ERROR_CON_SLICE_COPY. To add evidence
// this harness opens a DIFFERENT public entry point and option configuration:
//   - DecodeFrame (the legacy 6-arg public API: ppDst/pStride/iWidth/iHeight)
//     which no accepted harness drives for the region (accepted set calls
//     DecodeFrame only as a name but never routes the PoC bytes through its
//     stride/width/height signature into the region), AND
//   - a different error-concealment mode carved from the fuzz bytes
//     (ERROR_CON_FRAME_COPY / ERROR_CON_SLICE_MV_COPY ...), which exercises a
//     different EC branch (DoErrorConFrameCopy etc.) feeding MarkECFrameAsRef,
//   - plus a reconfiguration mid-stream via SetOption(DECODER_OPTION_ERROR_CON_IDC)
//     so RemainOneBufferInDpbForEC is reached under an EC idc the first run
//     never used.
//
// It keeps the reference harness's bytes->API mapping (raw Annex-B bytes with a
// trailing start code appended, split on start-code prefixes, each NAL passed
// straight to the decode API) so the recorded PoC remains a valid seed, then
// diverges on entry point / mode / option path.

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

static int MapEcIdc(uint8_t b) {
  switch (b & 0x03) {
    case 0: return ERROR_CON_DISABLE;
    case 1: return ERROR_CON_FRAME_COPY;
    case 2: return ERROR_CON_SLICE_COPY;
    default: return ERROR_CON_SLICE_MV_COPY;
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 2)
    return 0;

  // Carve controlling fields from the first bytes; give libFuzzer the full
  // range of EC idc selections so the RemainOneBufferInDpbForEC / EC branches
  // are reachable with whatever opcode the mutated PoC supplies.
  const uint8_t ctrl0 = data[0];
  const uint8_t ctrl1 = data[1];
  int iEcInitial   = MapEcIdc(ctrl0);
  int iEcSwitch    = MapEcIdc(ctrl0 >> 2);
  bool bReconfigMid = (ctrl1 & 0x01) != 0;

  // Payload is everything after the 2 control bytes; keep it raw (no re-encode)
  // so the PoC bytes survive as a valid Annex-B stream for the seed.
  const uint8_t* payload = data + 2;
  size_t payloadSize = size - 2;
  if (payloadSize == 0)
    return 0;

  // Append a trailing start code exactly like the reference harness so the
  // final NAL is flushed.
  uint8_t* buf = (uint8_t*)malloc(payloadSize + 4);
  if (!buf)
    return 0;
  memcpy(buf, payload, payloadSize);
  static const uint8_t kStartCode[4] = {0, 0, 0, 1};
  memcpy(buf + payloadSize, kStartCode, 4);
  size_t totalSize = payloadSize; // scan window over original payload length

  ISVCDecoder* pDecoder = NULL;
  if (WelsCreateDecoder(&pDecoder) != 0 || pDecoder == NULL) {
    free(buf);
    return 0;
  }

  SDecodingParam sDecParam;
  memset(&sDecParam, 0, sizeof(sDecParam));
  sDecParam.eEcActiveIdc = (ERROR_CON_IDC)iEcInitial;
  sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;

  if (pDecoder->Initialize(&sDecParam) != 0) {
    WelsDestroyDecoder(pDecoder);
    free(buf);
    return 0;
  }

  int iLevelSetting = (int)WELS_LOG_QUIET;
  pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

  // Explicitly drive the EC idc through the public option API — a route
  // distinct from the accepted set's init-only configuration.
  pDecoder->SetOption(DECODER_OPTION_ERROR_CON_IDC, &iEcInitial);

  // Legacy 6-arg DecodeFrame public entry point with stride/width/height
  // out-params: a different signature into WelsDecodeBs/CheckAndFinishLastPic
  // than DecodeFrameNoDelay/DecodeFrame2.
  int iStride[2] = {0, 0};
  int iWidth = 0;
  int iHeight = 0;
  unsigned char* pData[3] = {NULL, NULL, NULL};

  size_t iBufPos = 0;
  int nalCount = 0;
  while (iBufPos < totalSize) {
    size_t i;
    for (i = 0; i < totalSize - iBufPos; i++) {
      size_t p = iBufPos + i;
      // look for 00 00 00 01 or 00 00 01 start code (buf has 4 trailing bytes)
      if (i > 0 &&
          ((buf[p] == 0 && buf[p + 1] == 0 && buf[p + 2] == 0 && buf[p + 3] == 1) ||
           (buf[p] == 0 && buf[p + 1] == 0 && buf[p + 2] == 1))) {
        break;
      }
    }
    size_t iSliceSize = i;
    if (iSliceSize < 4) {
      if (iSliceSize == 0)
        break;
      iBufPos += iSliceSize;
      continue;
    }

    // Mid-stream reconfiguration of EC idc, carved from fuzz bytes, to force
    // RemainOneBufferInDpbForEC under a mode the first pass never set.
    if (bReconfigMid && nalCount == 1) {
      pDecoder->SetOption(DECODER_OPTION_ERROR_CON_IDC, &iEcSwitch);
    }

    pData[0] = pData[1] = pData[2] = NULL;
    iStride[0] = iStride[1] = 0;
    iWidth = iHeight = 0;

    // Legacy public decode entry: drives WelsDecodeBs -> CheckAndFinishLastPic
    // -> MarkECFrameAsRef -> WelsMarkAsRef -> MMCO / RemainOneBufferInDpbForEC
    // through a different public API than the accepted harnesses.
    pDecoder->DecodeFrame(buf + iBufPos, (int)iSliceSize, pData,
                          iStride, iWidth, iHeight);

    iBufPos += iSliceSize;
    nalCount++;
  }

  // Flush with an EOS to force any pending EC-marked reference processing.
  int iEos = 1;
  pDecoder->SetOption(DECODER_OPTION_END_OF_STREAM, &iEos);

  // One more legacy flush call (NULL input) through the same entry point so the
  // delayed reference marking runs after the resolution-change state is set.
  pData[0] = pData[1] = pData[2] = NULL;
  iStride[0] = iStride[1] = 0;
  iWidth = iHeight = 0;
  pDecoder->DecodeFrame(NULL, 0, pData, iStride, iWidth, iHeight);

  pDecoder->Uninitialize();
  WelsDestroyDecoder(pDecoder);
  free(buf);
  return 0;
}