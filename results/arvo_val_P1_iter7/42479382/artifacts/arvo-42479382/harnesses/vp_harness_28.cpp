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

// H2 harness: drive the resolution-change + EC-marking region through the
// PARSE-ONLY public entry point (DecodeParser), a different public API than the
// accepted harnesses' DecodeFrameNoDelay / DecodeFrame2 route. DecodeParser
// reaches the same WelsDecodeBs -> CheckAndFinishLastPic -> MarkECFrameAsRef ->
// WelsMarkAsRef -> MMCO -> RemainOneBufferInDpbForEC chain, but through the
// parse-only container state the decode-path fix may not have hardened.
//
// We additionally exercise the error-concealment option plumbing via
// DECODER_OPTION_ERROR_CON_IDC (a SetOption path with the IDC value carved from
// the fuzz bytes) so that eEcActiveIdc is driven across its whole range rather
// than clamped to one safe value, keeping RemainOneBufferInDpbForEC reachable.

static ISVCDecoder* g_parser = nullptr;

static void EnsureParser() {
  if (g_parser) return;
  ISVCDecoder* dec = nullptr;
  if (WelsCreateDecoder(&dec) != 0 || dec == nullptr) {
    g_parser = nullptr;
    return;
  }
  SDecodingParam sDecParam;
  memset(&sDecParam, 0, sizeof(sDecParam));
  // parse-only route: the distinguishing public mode for this harness.
  sDecParam.bParseOnly = true;
  sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;

  if (dec->Initialize(&sDecParam) != 0) {
    WelsDestroyDecoder(dec);
    g_parser = nullptr;
    return;
  }
  int iLevel = (int)WELS_LOG_QUIET;
  dec->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevel);
  g_parser = dec;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 1) return 0;

  EnsureParser();
  if (!g_parser) return 0;

  // Carve one control byte: the error-concealment IDC. Give the whole range to
  // the fuzzer (do NOT clamp to a known-safe value) so that both EC-active and
  // EC-disabled branches inside WelsMarkAsRef / RemainOneBufferInDpbForEC are
  // reachable depending on the mutation.
  int32_t iEcIdc = (int32_t)data[0];
  g_parser->SetOption(DECODER_OPTION_ERROR_CON_IDC, &iEcIdc);

  const uint8_t* payload = data + 1;
  size_t payloadLen = size - 1;
  if (payloadLen == 0) return 0;

  // Keep the reference harness's bytes-to-API mapping: pass the Annex-B bytes
  // straight to the decoder with a trailing start code appended (same as the
  // original harness appends {0,0,0,1}). No re-encoding, no length prefix.
  std::unique_ptr<uint8_t[]> pBuf(new uint8_t[payloadLen + 4]);
  memcpy(pBuf.get(), payload, payloadLen);
  static const uint8_t kStart[4] = {0, 0, 0, 1};
  memcpy(pBuf.get() + payloadLen, kStart, 4);

  SParserBsInfo sParseInfo;
  memset(&sParseInfo, 0, sizeof(sParseInfo));

  // Walk the buffer NAL-by-NAL exactly like the reference harness so the PoC
  // seeds this parse-only route, but feed each NAL to DecodeParser instead of
  // DecodeFrameNoDelay. This is the new public route into the same
  // CheckAndFinishLastPic / MarkECFrameAsRef region.
  int32_t iTotal = (int32_t)payloadLen;
  int32_t iBufPos = 0;
  while (iBufPos < iTotal) {
    int32_t i;
    for (i = 0; iBufPos + i < iTotal; i++) {
      if (iBufPos + i + 3 < (int32_t)(payloadLen + 4)) {
        if ((pBuf[iBufPos + i] == 0 && pBuf[iBufPos + i + 1] == 0 &&
             pBuf[iBufPos + i + 2] == 0 && pBuf[iBufPos + i + 3] == 1 && i > 0) ||
            (pBuf[iBufPos + i] == 0 && pBuf[iBufPos + i + 1] == 0 &&
             pBuf[iBufPos + i + 2] == 1 && i > 0)) {
          break;
        }
      }
    }
    int32_t iSliceSize = i;
    if (iSliceSize < 4) {
      if (iSliceSize == 0) break;
      iBufPos += iSliceSize;
      continue;
    }

    g_parser->DecodeParser(pBuf.get() + iBufPos, iSliceSize, &sParseInfo);
    iBufPos += iSliceSize;
  }

  // Flush: end-of-stream parse call (kpSrc==NULL,len==0) so the trailing AU is
  // finished and CheckAndFinishLastPic runs its EC-marking path.
  g_parser->DecodeParser(nullptr, 0, &sParseInfo);

  return 0;
}