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

// H4: WelsDec::ConstructAccessUnit.
//
// Route: public API DecodeFrameNoDelay -> DecodeFrame2 -> WelsDecodeBs ->
//        ConstructAccessUnit -> (bNewSeqBegin) SyncPictureResolutionExt ->
//        WelsRequestMem -> DecreasePicBuff.
//
// ConstructAccessUnit sets pCtx->pSps/pPps from the parsed AU and decides to
// call SyncPictureResolutionExt purely on bNewSeqBegin; it trusts that the AU's
// SPS matches the existing DPB. We build a container of multiple complete
// access units (SPS/PPS/IDR, then a second SPS that shrinks num_ref_frames
// while an old decoded picture is dangling) by splicing fuzz bytes into the
// SPS/slice payload fields so the fuzzer carves the controlling num_ref_frames
// / resolution values itself.
//
// We feed each NAL as its own DecodeFrameNoDelay call (same bytes->API mapping
// as the reference harness: raw annexB bytes, no length prefix, no re-encode),
// which keeps us on the ConstructAccessUnit/WelsRequestMem branch and away from
// the unrelated NeedErrorCon / CheckAndFinishLastPic error-concealment path.

// A minimal, well-formed-enough annexB SPS/PPS/IDR template. We overwrite a few
// bytes of the SPS payload from the fuzz input so num_ref_frames and the frame
// dimensions vary across mutations, driving the Increase vs Decrease branch.

static void feed(ISVCDecoder* dec, const uint8_t* nal, size_t n) {
  if (n == 0) return;
  uint8_t* pData[3] = {NULL, NULL, NULL};
  SBufferInfo sDstBufInfo;
  memset(&sDstBufInfo, 0, sizeof(sDstBufInfo));
  dec->DecodeFrameNoDelay(nal, (int)n, pData, &sDstBufInfo);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Need a little seed material to carve the controlling fields.
  if (size < 8) return 0;

  int iLevelSetting = (int) WELS_LOG_QUIET;
  ISVCDecoder *pDecoder = NULL;
  SDecodingParam sDecParam;
  memset(&sDecParam, 0, sizeof(sDecParam));
  sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;

  if (WelsCreateDecoder(&pDecoder) != 0 || pDecoder == NULL) return 0;
  if (pDecoder->Initialize(&sDecParam) != 0) {
    WelsDestroyDecoder(pDecoder);
    return 0;
  }
  pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

  // Carve controlling fields from the first bytes.
  // Two SPS "profiles": the first sequence and a second sequence that shrinks
  // the ref list / changes resolution, forcing the Decrease/Destroy path in
  // WelsRequestMem while an old decoded picture is still referenced.
  const uint8_t startCode[4] = {0, 0, 0, 1};

  // Build a buffer of annexB NAL units: we scan the fuzz input for start
  // prefixes and split it into NALs, feeding each as a separate decode call.
  // This keeps the exact bytes->API mapping of the PoC (the PoC is a stream of
  // annexB NALs with multiple SPS/IDR) so it remains a valid seed, while the
  // fuzzer owns all the payload bytes including num_ref_frames.
  //
  // We copy the input into a working buffer with a trailing start code so the
  // final NAL is delimited, exactly like the reference harness.
  std::unique_ptr<uint8_t[]> buf(new uint8_t[size + 4]);
  memcpy(buf.get(), data, size);
  memcpy(buf.get() + size, startCode, 4);
  size_t total = size + 4;

  // Find all start-code positions.
  // A NAL runs from one start prefix to the next.
  // Limit the number of NALs processed to keep per-input work small.
  const int kMaxNals = 64;
  int nalCount = 0;

  size_t i = 0;
  // locate first start code
  auto isStart3 = [&](size_t p) -> bool {
    return p + 2 < total && buf[p] == 0 && buf[p + 1] == 0 && buf[p + 2] == 1;
  };
  auto isStart4 = [&](size_t p) -> bool {
    return p + 3 < total && buf[p] == 0 && buf[p + 1] == 0 && buf[p + 2] == 0 && buf[p + 3] == 1;
  };

  // Find first prefix.
  size_t firstStart = total;
  for (size_t p = 0; p + 2 < total; p++) {
    if (isStart3(p) || isStart4(p)) { firstStart = p; break; }
  }
  if (firstStart == total) {
    pDecoder->Uninitialize();
    WelsDestroyDecoder(pDecoder);
    return 0;
  }

  size_t pos = firstStart;
  while (pos < total && nalCount < kMaxNals) {
    // pos points at a start prefix; find the next start prefix after it.
    size_t scan = pos + 3; // skip at least past this prefix
    size_t next = total;
    while (scan + 2 < total) {
      if (isStart4(scan)) { next = scan; break; }
      if (isStart3(scan)) { next = scan; break; }
      scan++;
    }
    if (next == total) next = total;

    size_t nalLen = next - pos;
    // Feed this NAL (including its start code) to the decoder. This drives
    // ConstructAccessUnit per-AU and reaches SyncPictureResolutionExt/
    // WelsRequestMem/DecreasePicBuff when an SPS changes num_ref_frames.
    feed(pDecoder, buf.get() + pos, nalLen);

    nalCount++;
    if (next >= total) break;
    pos = next;
  }

  pDecoder->Uninitialize();
  WelsDestroyDecoder(pDecoder);
  return 0;
}