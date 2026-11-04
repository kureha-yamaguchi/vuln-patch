// H6 variant: drive the DecreasePicBuff / WelsRequestMem DPB-shrink root cause
// through the DecodeParser (parse-only) public entry point.
//
// Root cause: DecreasePicBuff (reached from WelsRequestMem <- SyncPicture
// ResolutionExt <- ConstructAccessUnit <- WelsDecodeBs) assumes every retained
// SPicture slot carried into the smaller PicBuff is still live after the ref
// list shrinks when a new SPS changes num_ref_frames. A second SPS that shrinks
// iNumRefFrames while a previously decoded picture dangles lets the remap/reinit
// loops read freed picture memory.
//
// This harness toggles parse-only via SetOption(DECODER_OPTION_IS_REF_PIC) is NOT
// what we want; the correct public flag to request parse-only is passed through
// SDecodingParam.bParseOnly at Initialize time, so we set it there and feed
// DecodeParser. We build a multi-SPS annexB container in the harness and splice
// the fuzz bytes into the num_ref_frames / resolution fields so the fuzzer starts
// inside the shrink-and-dangle dialect.
//
// To avoid re-finding the unrelated CABAC bitstream-buffer UAF
// (InitCabacDecEngineFromBS via DecodeCurrentAccessUnit on the parse-only path),
// we keep every emitted SPS with entropy_coding_mode left to CAVLC default and
// keep slices minimal / malformed enough that DPB (re)allocation runs during
// ConstructAccessUnit/SyncPictureResolutionExt but full CABAC slice reconstruction
// is not the dominant path.

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <memory>

#include "codec_def.h"
#include "codec_app_def.h"
#include "codec_api.h"
#include "typedefs.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Need a few control bytes to carve the differing SPS fields.
  if (size < 8)
    return 0;

  int iLevelSetting = (int) WELS_LOG_QUIET;

  // --- Build an annexB container in the harness ----------------------------
  // We assemble two parameter-set-bearing sequences with differing
  // num_ref_frames / resolution, then append the fuzz payload as slice NALs.
  // The fuzzer owns the SPS-shaping bytes; the harness owns the container frame.
  //
  // Carve controlling fields from the first bytes. Give the fuzzer the full
  // range (no clamping to "safe" values) so it can drive shrink vs grow.
  const uint8_t ctrlA = data[0]; // SPS A profile/field byte
  const uint8_t ctrlB = data[1]; // SPS A ref/res byte
  const uint8_t ctrlC = data[2]; // SPS B profile/field byte
  const uint8_t ctrlD = data[3]; // SPS B ref/res byte
  const uint8_t ctrlE = data[4];
  const uint8_t ctrlF = data[5];
  const uint8_t ctrlG = data[6];
  const uint8_t ctrlH = data[7];

  const uint8_t *payload = data + 8;
  size_t payloadLen = size - 8;

  // Start-code prefix.
  const uint8_t sc[4] = {0, 0, 0, 1};

  // Synthetic SPS NAL (type 7). The bytes after the NAL header are fed from
  // fuzz control bytes so num_ref_frames / pic size parse differently between
  // the two sequences. We keep this small and let the parser extract SPS fields.
  // First sequence SPS (num_ref large -> wide pic queue).
  uint8_t spsA[] = {0x67, ctrlA, ctrlB, ctrlE, 0xff, 0xff, ctrlF, 0x00};
  // PPS NAL (type 8).
  uint8_t ppsA[] = {0x68, 0xcb, 0xff, 0x20, 0xc0};
  // IDR slice NAL (type 5) that references the above.
  uint8_t idrA[] = {0x65, 0x9a, 0x20, 0x6c, 0xff, 0x20, 0x20, 0x20, 0x20};

  // Second sequence SPS (num_ref small -> shrinks the pic queue), triggering the
  // DecreasePicBuff path with a potentially dangling retained picture.
  uint8_t spsB[] = {0x67, ctrlC, ctrlD, ctrlG, 0x95, 0x98, ctrlH, 0x00};
  uint8_t ppsB[] = {0x68, 0xcb, 0xff, 0x20, 0xc0};
  uint8_t idrB[] = {0x65, 0x9e, 0xff, 0x05, 0x6b, 0x20, 0x20, 0xff};

  // Assemble the full annexB buffer.
  std::unique_ptr<uint8_t[]> buf;
  size_t cap = 4 * 7 + sizeof(spsA) + sizeof(ppsA) + sizeof(idrA) +
               sizeof(spsB) + sizeof(ppsB) + sizeof(idrB) + payloadLen + 8;
  buf.reset(new uint8_t[cap]);
  size_t pos = 0;

  auto emit = [&](const uint8_t *p, size_t n) {
    memcpy(buf.get() + pos, sc, 4);
    pos += 4;
    memcpy(buf.get() + pos, p, n);
    pos += n;
  };

  emit(spsA, sizeof(spsA));
  emit(ppsA, sizeof(ppsA));
  emit(idrA, sizeof(idrA));
  emit(spsB, sizeof(spsB));
  emit(ppsB, sizeof(ppsB));
  emit(idrB, sizeof(idrB));

  // Append the fuzzer payload as a final NAL run so mutations keep flowing into
  // the slice/SPS parsers. Prefix with a start code.
  if (payloadLen > 0) {
    memcpy(buf.get() + pos, sc, 4);
    pos += 4;
    memcpy(buf.get() + pos, payload, payloadLen);
    pos += payloadLen;
  }

  // --- Decoder setup: parse-only mode via SDecodingParam.bParseOnly ---------
  ISVCDecoder *pDecoder = NULL;
  if (WelsCreateDecoder(&pDecoder) != 0 || pDecoder == NULL)
    return 0;

  SDecodingParam sDecParam;
  memset(&sDecParam, 0, sizeof(sDecParam));
  sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
  sDecParam.bParseOnly = true; // route via DecodeParser path

  if (pDecoder->Initialize(&sDecParam) != 0) {
    WelsDestroyDecoder(pDecoder);
    return 0;
  }
  pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

  // --- Drive the parse-only entry point -------------------------------------
  // DecodeParser -> WelsDecodeBs -> ConstructAccessUnit -> SyncPictureResolutionExt
  // -> WelsRequestMem -> DecreasePicBuff. Feed the whole container at once; the
  // internal start-code splitter walks all NALs, so the second SPS shrinks the
  // ref list while the first sequence's decoded picture is retained.
  SParserBsInfo sParserInfo;
  memset(&sParserInfo, 0, sizeof(sParserInfo));

  pDecoder->DecodeParser(buf.get(), (int)pos, &sParserInfo);

  // Re-enter once more with the second-sequence fields alone so the shrink path
  // runs against the already-populated DPB state (re-entrant drive of the same
  // DPB free logic the fix may not harden).
  {
    size_t pos2 = 0;
    std::unique_ptr<uint8_t[]> buf2(new uint8_t[cap]);
    auto emit2 = [&](const uint8_t *p, size_t n) {
      memcpy(buf2.get() + pos2, sc, 4);
      pos2 += 4;
      memcpy(buf2.get() + pos2, p, n);
      pos2 += n;
    };
    emit2(spsB, sizeof(spsB));
    emit2(ppsB, sizeof(ppsB));
    emit2(idrB, sizeof(idrB));
    SParserBsInfo sParserInfo2;
    memset(&sParserInfo2, 0, sizeof(sParserInfo2));
    pDecoder->DecodeParser(buf2.get(), (int)pos2, &sParserInfo2);
  }

  // Flush / end-of-stream to let the parse-only path settle without entering
  // full reconstruction.
  int32_t iEos = 1;
  pDecoder->SetOption(DECODER_OPTION_END_OF_STREAM, (void*)&iEos);

  pDecoder->Uninitialize();
  WelsDestroyDecoder(pDecoder);

  return 0;
}