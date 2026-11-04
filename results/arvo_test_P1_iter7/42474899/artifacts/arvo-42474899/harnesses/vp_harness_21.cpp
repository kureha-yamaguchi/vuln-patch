// H2 harness: drive WelsDec::WelsRequestMem via the DecodeFrame public entry
// (CWelsDecoder::DecodeFrame, int*/int&-stride variant), a route NOT exercised
// by the reference harness (which uses DecodeFrameNoDelay). Feed a synthetic
// annexB H.264 stream with two SPS of differing resolution + num_ref_frames so
// SyncPictureResolutionExt->WelsRequestMem takes the resolution-change / decrease
// branch, exercising the stale-DPB assumption one frame upstream of DecreasePicBuff.

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include "codec_def.h"
#include "codec_app_def.h"
#include "codec_api.h"
#include "read_config.h"
#include "typedefs.h"
#include "measure_time.h"

// One decoder instance, created once, reused across inputs for speed.
// DecodeFrame is the "legacy" public entry (int* stride, int& width/height) that
// no accepted harness currently calls; it routes to DecodeFrame2 -> WelsDecodeBs
// -> ConstructAccessUnit -> SyncPictureResolutionExt -> WelsRequestMem.
static ISVCDecoder* g_pDecoder = nullptr;

static ISVCDecoder* GetDecoder() {
  if (g_pDecoder == nullptr) {
    SDecodingParam sDecParam;
    memset(&sDecParam, 0, sizeof(sDecParam));
    sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
    sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;
    if (WelsCreateDecoder(&g_pDecoder) != 0 || g_pDecoder == nullptr) {
      g_pDecoder = nullptr;
      return nullptr;
    }
    g_pDecoder->Initialize(&sDecParam);
    int iLevelSetting = (int)WELS_LOG_QUIET;
    g_pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);
  }
  return g_pDecoder;
}

// Append a NAL with a 4-byte start code. The caller supplies the full NAL payload
// (including the 1-byte NAL header byte).
static void AppendNal(std::vector<uint8_t>& out, const uint8_t* nal, size_t len) {
  out.push_back(0x00);
  out.push_back(0x00);
  out.push_back(0x00);
  out.push_back(0x01);
  out.insert(out.end(), nal, nal + len);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  ISVCDecoder* dec = GetDecoder();
  if (!dec) return 0;

  // We build a container that starts the library inside the annexB/multi-SPS
  // dialect, then splice the fuzz bytes into the SPS/slice bodies so the fuzzer
  // controls resolution and num_ref_frames fields without having to rediscover
  // the start-code framing.
  //
  // Layout of synthetic stream:
  //   [SPS #1]  [PPS]  [IDR slice #1]
  //   [SPS #2]  [IDR slice #2]
  // SPS #2 changes resolution + num_ref_frames relative to SPS #1, driving the
  // resolution-change / decrease path in WelsRequestMem.

  // Carve a small amount of control from the front; leave the rest as payload
  // the fuzzer freely mutates to form valid-enough SPS bitstreams.
  // We do NOT clamp the carved fields: give the fuzzer the whole range so it can
  // violate WelsRequestMem's assumptions about iMbWidth/iMbHeight/iNumRefFrames.
  std::vector<uint8_t> stream;
  stream.reserve(size + 64);

  // Build each NAL by taking the real NAL header byte we need and then letting the
  // fuzz payload fill the RBSP. SPS = type 7, PPS = type 8, IDR slice = type 5.
  // The fuzz bytes carry the actual SPS fields (profile/level/width/height/
  // num_ref_frames encoded as exp-golomb in the RBSP), so the fuzzer owns them.

  // Partition the fuzz input into up to 5 chunks for the 5 NALs.
  // Any absent chunk falls back to a minimal placeholder so the stream is still
  // well-framed and the decoder reaches WelsRequestMem via the new-seq path.
  const size_t kParts = 5;
  size_t base = size / kParts;

  const uint8_t* p = data;
  size_t remaining = size;

  auto take = [&](size_t want) -> std::pair<const uint8_t*, size_t> {
    size_t n = want <= remaining ? want : remaining;
    const uint8_t* r = p;
    p += n;
    remaining -= n;
    return std::make_pair(r, n);
  };

  // NAL header bytes for each unit type (nal_ref_idc set high for ref pictures).
  // SPS: 0x67, PPS: 0x68, IDR slice: 0x65.
  auto emitNal = [&](uint8_t nalHeader, const uint8_t* body, size_t bodyLen) {
    std::vector<uint8_t> nal;
    nal.push_back(nalHeader);
    if (bodyLen) nal.insert(nal.end(), body, body + bodyLen);
    else nal.push_back(0x00); // minimal non-empty RBSP
    AppendNal(stream, nal.data(), nal.size());
  };

  // SPS #1
  {
    auto ch = take(base);
    emitNal(0x67, ch.first, ch.second);
  }
  // PPS
  {
    auto ch = take(base);
    emitNal(0x68, ch.first, ch.second);
  }
  // IDR slice #1
  {
    auto ch = take(base);
    emitNal(0x65, ch.first, ch.second);
  }
  // SPS #2 (resolution / num_ref_frames change)
  {
    auto ch = take(base);
    emitNal(0x67, ch.first, ch.second);
  }
  // IDR slice #2 (consume whatever remains)
  {
    auto ch = take(remaining);
    emitNal(0x65, ch.first, ch.second);
  }

  // Also splice the raw original fuzz bytes at the tail as a free-form annexB
  // continuation so the fuzzer can grow arbitrary extra NALs (more SPS/IDR with
  // differing ref counts) and keep the recorded PoC meaningful as a seed.
  // The PoC begins with 00 00 01 start codes already, so appending the raw bytes
  // preserves its bytes-to-API mapping into the stream.
  stream.insert(stream.end(), data, data + size);

  // Drive through the DecodeFrame legacy entry point (new route).
  unsigned char* pData[3] = {nullptr, nullptr, nullptr};
  int iStride[2] = {0, 0};
  int iWidth = 0;
  int iHeight = 0;

  dec->DecodeFrame(stream.data(), (int)stream.size(), pData, iStride, iWidth, iHeight);

  // Flush: feed end-of-stream so the DPB free/reorder paths run on this state,
  // re-entering ConstructAccessUnit/WelsRequestMem logic along the flush route.
  int iEnd = 1;
  dec->SetOption(DECODER_OPTION_END_OF_STREAM, (void*)&iEnd);
  dec->DecodeFrame(nullptr, 0, pData, iStride, iWidth, iHeight);

  // Oracle: if the decoder reports a non-trivial resolution, stride must be
  // consistent with it. A correct implementation never returns a positive width
  // with a zero/negative luma stride. This catches a fix that leaves WelsRequestMem
  // with a half-reallocated PicBuff (mismatched dimensions) without crashing.
  if (iWidth > 0 && iHeight > 0 && pData[0] != nullptr) {
    if (iStride[0] < iWidth) {
      fprintf(stderr,
              "[oracle:stride-lt-width] width=%d height=%d stride0=%d\n",
              iWidth, iHeight, iStride[0]);
      std::abort();
    }
  }

  return 0;
}