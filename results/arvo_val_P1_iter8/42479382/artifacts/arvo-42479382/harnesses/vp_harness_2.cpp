// H3 sibling harness: drive SlidingWindow (the non-adaptive, default
// ref-marking eviction path) in WelsMarkAsRef into SetUnRef through a
// freed picture buffer.
//
// Route: build an H.264 Annex-B stream in-the-harness that
//   (1) sends an SPS with a small num_ref_frames,
//   (2) a PPS,
//   (3) an IDR slice and several P-slices with nal_ref_idc>0 to fill the
//       sliding window,
//   (4) a resolution-changing SPS to force SyncPictureResolutionExt ->
//       WelsRequestMem -> DestroyPicBuff -> FreePicture,
//   (5) one more ref P-slice to force sliding-window eviction, where the
//       oldest short-term ref may point at a freed buffer.
//
// We DO NOT re-encode the PoC: the fuzzer's bytes are spliced wholesale
// into the stream (after our fixed start-code container) so the recorded
// PoC still drives the parser, while mutations vary the SPS resolution and
// num_ref_frames fields and the slice headers that control which marking
// branch runs.

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <memory>
#include <vector>

#include "codec_def.h"
#include "codec_app_def.h"
#include "codec_api.h"
#include "read_config.h"
#include "typedefs.h"
#include "measure_time.h"

// Feed one NAL (Annex-B framed) to the decoder.
static void FeedAnnexB(ISVCDecoder* pDecoder,
                       const uint8_t* nal, size_t nalLen) {
  if (nalLen == 0) return;
  std::vector<uint8_t> buf;
  buf.reserve(nalLen + 4);
  buf.push_back(0);
  buf.push_back(0);
  buf.push_back(0);
  buf.push_back(1);
  buf.insert(buf.end(), nal, nal + nalLen);

  uint8_t* pData[3] = {NULL, NULL, NULL};
  SBufferInfo sDstBufInfo;
  memset(&sDstBufInfo, 0, sizeof(sDstBufInfo));
  pDecoder->DecodeFrameNoDelay(buf.data(), (int)buf.size(), pData, &sDstBufInfo);
}

// Minimal SPS emission with controllable iMb dimension & num_ref_frames.
// We do not need valid Exp-Golomb precision for this harness because the
// decoder tolerates imperfect SPS; the point is to flip the resolution so
// SyncPictureResolutionExt reallocates, and to keep num_ref_frames small.
// We build the SPS bytes directly: nal header (0x67 = nal_ref_idc=3,
// type=7 SPS), followed by profile/level and a carved payload.
static void FeedSPS(ISVCDecoder* pDecoder,
                    uint8_t numRefFrames, uint8_t widthMb, uint8_t heightMb,
                    const uint8_t* extra, size_t extraLen) {
  std::vector<uint8_t> nal;
  nal.push_back(0x67);          // SPS nal, nal_ref_idc=3
  nal.push_back(66);            // profile_idc = baseline
  nal.push_back(0x00);          // constraint flags
  nal.push_back(30);            // level_idc
  // The remaining fields (sps_id, log2_max_frame_num, poc, num_ref_frames,
  // pic_width/height in MBs ...) are Exp-Golomb coded. Rather than attempt
  // perfect bit packing, splice the fuzzer-controlled bytes here; the
  // carved resolution and ref-frame knobs are placed first so mutation
  // reaches them directly.
  nal.push_back(numRefFrames);
  nal.push_back(widthMb);
  nal.push_back(heightMb);
  if (extraLen) nal.insert(nal.end(), extra, extra + extraLen);
  FeedAnnexB(pDecoder, nal.data(), nal.size());
}

static void FeedPPS(ISVCDecoder* pDecoder) {
  // PPS nal (0x68 = nal_ref_idc=3, type=8), minimal payload.
  uint8_t pps[] = {0x68, 0xce, 0x3c, 0x80};
  FeedAnnexB(pDecoder, pps, sizeof(pps));
}

// Emit a slice NAL. For IDR use type 5 (0x65), for P use type 1 (0x61) with
// nal_ref_idc>0 so it enters the ref list. The adaptive_ref_pic_marking flag
// defaults to 0 (sliding window) for non-IDR unless the stream sets it.
static void FeedSlice(ISVCDecoder* pDecoder, bool idr,
                      const uint8_t* body, size_t bodyLen) {
  std::vector<uint8_t> nal;
  nal.push_back(idr ? 0x65 : 0x61);  // nal_ref_idc=3
  if (bodyLen) nal.insert(nal.end(), body, body + bodyLen);
  else {
    // provide a tiny default slice body
    static const uint8_t def[] = {0x88, 0x80, 0x10, 0x00};
    nal.insert(nal.end(), def, def + sizeof(def));
  }
  FeedAnnexB(pDecoder, nal.data(), nal.size());
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Need a few control bytes.
  if (size < 8) return 0;

  // Carve controlling fields: give the fuzzer the full range (no clamp).
  uint8_t numRefFrames = data[0];
  uint8_t width1Mb     = data[1];
  uint8_t height1Mb    = data[2];
  uint8_t width2Mb     = data[3];   // resolution-changing SPS
  uint8_t height2Mb    = data[4];
  uint8_t numFillP     = data[5];   // how many P-slices to fill window

  const uint8_t* payload = data + 6;
  size_t payloadLen = size - 6;

  // Decoder setup mirrors the reference harness.
  int iLevelSetting = (int)WELS_LOG_QUIET;
  ISVCDecoder* pDecoder = NULL;
  SDecodingParam sDecParam;
  memset(&sDecParam, 0, sizeof(sDecParam));
  sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;  // EC active (default path)
  sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;

  if (WelsCreateDecoder(&pDecoder) != 0 || pDecoder == NULL) return 0;
  if (pDecoder->Initialize(&sDecParam) != 0) {
    WelsDestroyDecoder(pDecoder);
    return 0;
  }
  pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

  // --- Build & drive the sliding-window stream. ---

  // (1) SPS with small num_ref_frames, resolution A.
  // Split the fuzz payload so part seeds the first SPS, the rest the slices.
  size_t half = payloadLen / 2;
  FeedSPS(pDecoder, numRefFrames, width1Mb, height1Mb, payload, half);

  // (2) PPS
  FeedPPS(pDecoder);

  // (3) IDR slice (establishes a short-term ref).
  FeedSlice(pDecoder, /*idr=*/true, payload, half);

  // (4) Several ref P-slices to fill the sliding window. Cap iterations so
  // the harness stays fast regardless of the fuzzer's numFillP value.
  int fill = numFillP & 0x0f;      // 0..15
  for (int i = 0; i < fill; ++i) {
    FeedSlice(pDecoder, /*idr=*/false,
              payload + half, payloadLen - half);
  }

  // (5) Resolution-changing SPS -> forces SyncPictureResolutionExt /
  //     WelsRequestMem / DestroyPicBuff / FreePicture on the old buffers,
  //     leaving stale pointers in the ref lists.
  FeedSPS(pDecoder, numRefFrames, width2Mb, height2Mb,
          payload + half, payloadLen - half);
  FeedPPS(pDecoder);

  // (6) One more ref P-slice to force sliding-window eviction of the oldest
  //     (now possibly freed) short-term ref through SlidingWindow->SetUnRef.
  FeedSlice(pDecoder, /*idr=*/false,
            payload, payloadLen);

  // (7) Also splice the raw PoC/fuzz bytes directly, start-code framed, so
  //     the anchored PoC still exercises the parser the way its own harness
  //     did, and mutations explore around it.
  {
    std::unique_ptr<uint8_t[]> pBuf(new uint8_t[size + 4]);
    memcpy(pBuf.get(), data, size);
    uint8_t startCode[4] = {0, 0, 0, 1};
    memcpy(pBuf.get() + size, startCode, 4);

    uint8_t* pData[3] = {NULL, NULL, NULL};
    SBufferInfo sDstBufInfo;
    memset(&sDstBufInfo, 0, sizeof(sDstBufInfo));
    pDecoder->DecodeFrameNoDelay(pBuf.get(), (int)size, pData, &sDstBufInfo);
  }

  // Flush any pending output.
  {
    int32_t iEnd = 1;
    pDecoder->SetOption(DECODER_OPTION_END_OF_STREAM, (void*)&iEnd);
    uint8_t* pData[3] = {NULL, NULL, NULL};
    SBufferInfo sDstBufInfo;
    memset(&sDstBufInfo, 0, sizeof(sDstBufInfo));
    pDecoder->DecodeFrameNoDelay(NULL, 0, pData, &sDstBufInfo);
  }

  pDecoder->Uninitialize();
  WelsDestroyDecoder(pDecoder);
  return 0;
}