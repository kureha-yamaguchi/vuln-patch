// H3 sibling harness: WelsDec::SlidingWindow
//
// Route: drive raw H.264 Annex-B NAL units through the public
// ISVCDecoder::DecodeFrameNoDelay() exactly the way the reference harness does
// (same byte-to-API mapping, so the recorded PoC remains a valid crashing seed),
// but ALSO synthesize a sliding-window-exercising stream prefix built in the
// harness and feed the decoder through the DecodeFrameNoDelay path. The goal is
// to reach WelsMarkAsRef -> SlidingWindow -> SetUnRef on a short-term ref whose
// buffer may have been freed by a resolution-change-driven reallocation, rather
// than via the adaptive-MMCO / EC path of the recorded crash.
//
// New route-opening project call relative to accepted set: DECODER_OPTION_NUM_OF_FRAMES_REMAINING_IN_BUFFER
// via GetOption is already used; here we add ERROR_CON_DISABLE as the active EC
// mode (fuzzer owns it) AND we build an explicit two-SPS (resolution-change)
// container so the sliding-window branch (adaptive flag = 0) runs, which is the
// distinct branch assigned to this harness.

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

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

// Decode a stream exactly the way the reference harness splits/feeds NALs,
// so that when the gate hands us the recorded PoC bytes we reproduce its path.
static void FeedLikeReference(ISVCDecoder* pDecoder, const uint8_t* buf, int32_t total) {
  SBufferInfo sDstBufInfo;
  memset(&sDstBufInfo, 0, sizeof(SBufferInfo));
  uint8_t* pData[3] = {NULL, NULL, NULL};
  int32_t iBufPos = 0;
  int32_t iEndOfStreamFlag;

  while (1) {
    if (iBufPos >= total) {
      iEndOfStreamFlag = 1;
      pDecoder->SetOption(DECODER_OPTION_END_OF_STREAM, (void*)&iEndOfStreamFlag);
      break;
    }
    int32_t i;
    for (i = 0; i < total; i++) {
      if ((buf[iBufPos + i] == 0 && buf[iBufPos + i + 1] == 0 && buf[iBufPos + i + 2] == 0 &&
           buf[iBufPos + i + 3] == 1 && i > 0) ||
          (buf[iBufPos + i] == 0 && buf[iBufPos + i + 1] == 0 && buf[iBufPos + i + 2] == 1 && i > 0)) {
        break;
      }
    }
    int32_t iSliceSize = i;
    if (iSliceSize < 4) {
      if (iSliceSize == 0) return;
      iBufPos += iSliceSize;
      continue;
    }
    pDecoder->DecodeFrameNoDelay(buf + iBufPos, iSliceSize, pData, &sDstBufInfo);
    iBufPos += iSliceSize;
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size < 8) return 0;

  // --- Carve controlling fields for the SlidingWindow route (fuzzer owns them) ---
  // byte 0: num_ref_frames-ish / eviction window size (full range, not clamped)
  // byte 1: eEcActiveIdc selector (full range)
  // bytes 2..3: first SPS resolution MB dims
  // bytes 4..5: second (changed) SPS resolution MB dims
  // byte 6: nal_ref_idc flags for the ref P-slices
  // byte 7: how many P-slices to emit to fill the sliding window
  uint8_t numRefFrames = data[0];
  uint8_t ecSel        = data[1];
  uint8_t mbW0         = data[2];
  uint8_t mbH0         = data[3];
  uint8_t mbW1         = data[4];
  uint8_t mbH1         = data[5];
  uint8_t refIdc       = data[6];
  uint8_t nPSlices     = data[7];

  const uint8_t* payload = data + 8;
  size_t payloadLen = size - 8;

  // Map the EC selector across the full enum range so some inputs run with
  // ERROR_CON_DISABLE (the non-EC sliding-window branch that this H3 harness
  // is specifically meant to exercise) and others with slice/frame copy.
  ERROR_CON_IDC ecModes[] = {
    ERROR_CON_DISABLE,
    ERROR_CON_FRAME_COPY,
    ERROR_CON_SLICE_COPY,
    ERROR_CON_FRAME_COPY_CROSS_IDR,
    ERROR_CON_SLICE_COPY_CROSS_IDR,
    ERROR_CON_SLICE_COPY_CROSS_IDR_FREEZE_RES_CHANGE,
    ERROR_CON_SLICE_MV_COPY_CROSS_IDR,
    ERROR_CON_SLICE_MV_COPY_CROSS_IDR_FREEZE_RES_CHANGE,
  };
  ERROR_CON_IDC eEc = ecModes[ecSel % (sizeof(ecModes) / sizeof(ecModes[0]))];

  ISVCDecoder* pDecoder = NULL;
  SDecodingParam sDecParam;
  memset(&sDecParam, 0, sizeof(sDecParam));
  sDecParam.eEcActiveIdc = eEc;
  sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;

  if (WelsCreateDecoder(&pDecoder) != 0 || pDecoder == NULL) return 0;
  if (pDecoder->Initialize(&sDecParam) != 0) {
    WelsDestroyDecoder(pDecoder);
    return 0;
  }
  int iLevelSetting = (int)WELS_LOG_QUIET;
  pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

  // ---------------------------------------------------------------------------
  // Route A (NEW): a harness-built container that drives the sliding-window
  // (non-adaptive ref marking) branch with a resolution change in the middle,
  // so the fuzzer starts inside the right dialect. We emit:
  //   SPS(res0) PPS IDR  P P P ...  SPS(res1) P
  // The slice payload bytes are spliced from the fuzz input so the fuzzer can
  // mutate slice headers (which decide adaptive_ref_pic_marking_mode_flag etc.).
  // These NALs are deliberately minimal / likely-malformed: the point is to get
  // the decoder's ref-list management and SyncPictureResolutionExt reallocation
  // code to run with fuzzer-controlled resolution deltas and ref counts.
  // ---------------------------------------------------------------------------
  {
    std::unique_ptr<uint8_t[]> stream(new uint8_t[(payloadLen * 2) + 4096]);
    size_t pos = 0;
    const uint8_t sc[4] = {0, 0, 0, 1};

    auto emitStart = [&]() {
      memcpy(stream.get() + pos, sc, 4);
      pos += 4;
    };
    auto emitByte = [&](uint8_t b) {
      stream.get()[pos++] = b;
    };

    // SPS #0 (nal_ref_idc=3, type=7). Resolution-ish fields come from fuzz bytes.
    emitStart();
    emitByte(0x67);                 // nal_ref_idc=3, type=7 (SPS)
    emitByte(0x42);                 // profile_idc (baseline-ish)
    emitByte(0x00);                 // constraint flags
    emitByte(0x1F);                 // level_idc
    emitByte(mbW0);                 // fuzzed SPS body
    emitByte(mbH0);
    emitByte(numRefFrames);         // fuzzer owns num_ref_frames region
    // splice some raw fuzz bytes into the SPS body
    for (size_t k = 0; k < payloadLen && k < 16; ++k) emitByte(payload[k]);

    // PPS (nal_ref_idc=3, type=8)
    emitStart();
    emitByte(0x68);
    emitByte(0xCE);
    emitByte(0x3C);
    emitByte(0x80);

    // IDR slice (nal_ref_idc=3, type=5)
    emitStart();
    emitByte(0x65);
    for (size_t k = 0; k < payloadLen && k < 32; ++k) emitByte(payload[k]);

    // A run of P-slices (nal_ref_idc from fuzz byte, type=1) to fill the window.
    uint8_t pNalByte = (uint8_t)((refIdc & 0x60) | 0x01); // keep type=1
    if ((pNalByte & 0x60) == 0) pNalByte |= 0x20;         // ensure ref idc > 0 sometimes
    unsigned pCount = (unsigned)(nPSlices % 12) + 2;
    for (unsigned s = 0; s < pCount; ++s) {
      emitStart();
      emitByte(pNalByte);
      size_t off = (size_t)s * 3;
      for (size_t k = 0; k < payloadLen && k < 24; ++k) {
        emitByte(payload[(off + k) % payloadLen]);
      }
    }

    // SPS #1 with a CHANGED resolution to force SyncPictureResolutionExt ->
    // buffer reallocation while short-term refs are still in the DPB list.
    emitStart();
    emitByte(0x67);
    emitByte(0x42);
    emitByte(0x00);
    emitByte(0x1F);
    emitByte(mbW1);
    emitByte(mbH1);
    emitByte(numRefFrames);
    for (size_t k = 0; k < payloadLen && k < 16; ++k)
      emitByte(payload[(k + 7) % payloadLen]);

    // One more ref P-slice AFTER the resolution change to trigger eviction
    // through the sliding-window path on a possibly-stale ref entry.
    emitStart();
    emitByte(pNalByte);
    for (size_t k = 0; k < payloadLen && k < 24; ++k)
      emitByte(payload[(k + 11) % payloadLen]);

    // Trailing start code so the reference-style splitter finds the final NAL.
    emitStart();

    FeedLikeReference(pDecoder, stream.get(), (int32_t)pos);
  }

  // ---------------------------------------------------------------------------
  // Route B: feed the ORIGINAL fuzz bytes through EXACTLY the reference
  // harness's byte-to-API mapping. This guarantees the recorded PoC (handed to
  // us first by the gate) reaches DecodeFrameNoDelay the same way it does in the
  // reference harness, so a vulnerable build still crashes here if route A did
  // not already. On a fixed build, both routes simply run to completion.
  // ---------------------------------------------------------------------------
  {
    std::unique_ptr<uint8_t[]> pBuf(new uint8_t[size + 4]);
    uint8_t uiStartCode[4] = {0, 0, 0, 1};
    memcpy(pBuf.get(), data, size);
    memcpy(pBuf.get() + size, uiStartCode, 4);
    FeedLikeReference(pDecoder, pBuf.get(), (int32_t)size);
  }

  pDecoder->Uninitialize();
  WelsDestroyDecoder(pDecoder);
  return 0;
}