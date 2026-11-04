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

// H4: WelsResetRefPic via resolution change + MMCO_RESET / IDR, reached through
// the legacy CWelsDecoder::DecodeFrame (stride-based) public entry point --
// a route no accepted harness takes (they use DecodeFrameNoDelay / DecodeParser).
//
// We keep the PoC byte-to-API mapping: the fuzz bytes are fed verbatim as an
// Annex-B bitstream buffer to the decoder. Then we EXPLORE: we re-drive the same
// parsed state through the DecodeFrame legacy entry, splitting on start codes the
// way the reference harness does, and we additionally synthesize a small
// resolution-change + reset scaffold prefix carved from the first fuzz bytes so
// the decoder starts inside the right dialect.

static ISVCDecoder* g_dec = nullptr;

static ISVCDecoder* GetDecoder() {
  if (g_dec == nullptr) {
    SDecodingParam sDecParam;
    memset(&sDecParam, 0, sizeof(sDecParam));
    // EC active is essential for the MarkECFrameAsRef path in CheckAndFinishLastPic.
    sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
    sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
    WelsCreateDecoder(&g_dec);
    if (g_dec) {
      g_dec->Initialize(&sDecParam);
      int iLevel = (int)WELS_LOG_QUIET;
      g_dec->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevel);
    }
  }
  return g_dec;
}

// Feed a whole buffer by splitting into NAL-sized chunks on start-code prefixes,
// driving each chunk through the legacy DecodeFrame (stride-based) entry point.
static void DriveLegacyDecodeFrame(ISVCDecoder* dec, const uint8_t* buf, int32_t total) {
  int32_t iBufPos = 0;
  while (iBufPos < total) {
    int32_t i;
    int32_t remain = total - iBufPos;
    for (i = 0; i < remain; i++) {
      if (i + 3 < remain &&
          buf[iBufPos + i] == 0 && buf[iBufPos + i + 1] == 0 &&
          buf[iBufPos + i + 2] == 0 && buf[iBufPos + i + 3] == 1 && i > 0) {
        break;
      }
      if (i + 2 < remain &&
          buf[iBufPos + i] == 0 && buf[iBufPos + i + 1] == 0 &&
          buf[iBufPos + i + 2] == 1 && i > 0) {
        break;
      }
    }
    int32_t iSliceSize = i;
    if (iSliceSize < 4) {
      if (iSliceSize == 0) break;
      iBufPos += iSliceSize;
      continue;
    }
    // Legacy stride-based entry: chains DecodeFrame -> DecodeFrame2 -> WelsDecodeBs
    // -> CheckAndFinishLastPic -> MarkECFrameAsRef -> WelsMarkAsRef -> MMCO -> ...
    unsigned char* pData[3] = {nullptr, nullptr, nullptr};
    int iStride[2] = {0, 0};
    int iWidth = 0;
    int iHeight = 0;
    dec->DecodeFrame(buf + iBufPos, iSliceSize,
                     pData, iStride, iWidth, iHeight);
    iBufPos += iSliceSize;
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 8) return 0;

  ISVCDecoder* dec = GetDecoder();
  if (!dec) return 0;

  // --- Carve controlling bytes for the resolution-change / opcode exploration ---
  // These do NOT clamp the fuzzer; they only seed an optional synthetic prefix.
  // The first two bytes drive two "resolution" selectors; the next byte an
  // MMCO opcode selector for the scaffold tail. The fuzzer owns the full range.
  const uint8_t resSelA = data[0];
  const uint8_t resSelB = data[1];
  const uint8_t mmcoSel = data[2];
  (void)resSelA; (void)resSelB; (void)mmcoSel;

  // Build a buffer: a few synthetic start-code-delimited NAL fragments whose
  // bytes come straight from the fuzz input (so the decoder starts inside the
  // Annex-B dialect), followed by the raw fuzz payload. We bias the structure so
  // two distinct "frames" with differing low-order bytes appear, encouraging a
  // resolution change + re-marking across AU boundaries. We never re-encode the
  // original bytes into something else: the raw PoC bytes are passed through
  // verbatim as a trailing segment.
  //
  // Scaffold header per NAL: 00 00 00 01, then fuzz-derived payload bytes.
  const uint8_t startCode[4] = {0x00, 0x00, 0x00, 0x01};

  // First pass: drive the RAW fuzz input verbatim through the legacy entry.
  // This preserves the PoC's exact bytes->API mapping as an Annex-B stream.
  {
    std::unique_ptr<uint8_t[]> pRaw(new uint8_t[size + 4]);
    memcpy(pRaw.get(), data, size);
    memcpy(pRaw.get() + size, startCode, 4);
    DriveLegacyDecodeFrame(dec, pRaw.get(), (int32_t)size);
  }

  // Second pass: splice a synthetic prefix that intermixes start codes with
  // fuzz-derived bytes to provoke AU boundaries and resolution re-sync, then
  // append the raw payload again. This drives the same parsed state through a
  // different byte arrangement so MMCO_RESET / IDR after a resolution change can
  // be reached (WelsResetRefPic over a stale reference list).
  {
    // Compose: [SC][b0 b1 ...A...][SC][b.. ...B...][SC][raw payload]
    // Keep it small for speed.
    size_t half = size / 2;
    if (half < 1) half = 1;
    size_t cap = size + half + 32;
    std::unique_ptr<uint8_t[]> pMix(new uint8_t[cap + 4]);
    size_t w = 0;

    // Segment A: start code + first half of fuzz bytes, with resSelA nudging byte 0.
    memcpy(pMix.get() + w, startCode, 4); w += 4;
    if (half > 0) {
      memcpy(pMix.get() + w, data, half);
      // Nudge the leading byte of the "SPS-like" fragment with the resolution selector.
      pMix[w] = (uint8_t)(data[0] ^ resSelA);
      w += half;
    }

    // Segment B: start code + second half of fuzz bytes, nudged with resSelB and mmcoSel.
    memcpy(pMix.get() + w, startCode, 4); w += 4;
    size_t secondLen = size - half;
    if (secondLen > 0) {
      memcpy(pMix.get() + w, data + half, secondLen);
      pMix[w] = (uint8_t)(data[half] ^ resSelB);
      if (secondLen > 1) {
        pMix[w + 1] = (uint8_t)(data[half + 1] ^ mmcoSel);
      }
      w += secondLen;
    }

    // Trailing raw payload verbatim (anchor).
    memcpy(pMix.get() + w, startCode, 4); w += 4;
    memcpy(pMix.get() + w, data, size); w += size;

    // Terminate with a trailing start code so the last NAL closes.
    memcpy(pMix.get() + w, startCode, 4);

    DriveLegacyDecodeFrame(dec, pMix.get(), (int32_t)w);
  }

  // Flush: end-of-stream so any pending AU is finalized (runs CheckAndFinishLastPic
  // on the deferred frame -> the EC / re-marking path over the reference list).
  {
    int32_t iEnd = 1;
    dec->SetOption(DECODER_OPTION_END_OF_STREAM, (void*)&iEnd);
    unsigned char* pData[3] = {nullptr, nullptr, nullptr};
    int iStride[2] = {0, 0};
    int iWidth = 0, iHeight = 0;
    dec->DecodeFrame(nullptr, 0, pData, iStride, iWidth, iHeight);
    int32_t iEnd0 = 0;
    dec->SetOption(DECODER_OPTION_END_OF_STREAM, (void*)&iEnd0);
  }

  return 0;
}