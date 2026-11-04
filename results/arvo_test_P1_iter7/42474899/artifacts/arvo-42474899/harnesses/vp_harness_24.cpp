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

// Append an Annex-B NAL (start code 00 00 01 + payload) to a byte vector.
static void AppendNal(std::vector<uint8_t>& out, const uint8_t* payload, size_t len) {
  out.push_back(0x00);
  out.push_back(0x00);
  out.push_back(0x01);
  out.insert(out.end(), payload, payload + len);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  // We need at least a few control bytes for our carved SPS fields.
  if (size < 8)
    return 0;

  // Carve the controlling fields explicitly from the fuzz bytes, giving
  // libFuzzer the whole range (no clamping to "safe" values). These end up
  // spliced into the raw SPS payload bytes that feed ParseSps -> iMbWidth/
  // iMbHeight / iNumRefFrames, which drive SyncPictureResolutionExt /
  // WelsRequestMem's Increase vs Decrease vs resolution-change branch.
  const uint8_t ctl0 = data[0]; // SPS#1 dimension-ish byte
  const uint8_t ctl1 = data[1]; // SPS#1 ref/misc byte
  const uint8_t ctl2 = data[2]; // SPS#2 dimension-ish byte (resolution change)
  const uint8_t ctl3 = data[3]; // SPS#2 ref/misc byte (shrink ref list)

  // Remaining bytes become the mutated body spliced into slice/param payloads
  // so the fuzzer can explore parsing paths while we anchor the container.
  const uint8_t* body = data + 4;
  const size_t bodyLen = size - 4;

  std::vector<uint8_t> stream;
  stream.reserve(size + 64);

  // ---- Access Unit 1: SPS + PPS + IDR slice (first sequence) ----
  // Fixed NAL-header bytes make the decoder take the SPS/PPS/IDR branch;
  // the carved control byte and fuzz body fill the field positions that
  // ParseSps reads so the fuzzer can steer iMbWidth/iMbHeight/iNumRefFrames.
  {
    // SPS nal_unit_type = 7 (0x67 as header+first payload is the start code'd
    // nal header). Build a small SPS-shaped payload.
    uint8_t sps1[16];
    sps1[0] = 0x67;            // nal_ref_idc=3, type=7 (SPS)
    sps1[1] = 0x42;            // profile_idc (baseline-ish)
    sps1[2] = 0x00;            // constraint flags
    sps1[3] = ctl0;            // level_idc / dimension influence
    sps1[4] = ctl1;            // seq params / ref frames influence
    sps1[5] = (bodyLen > 0) ? body[0] : 0x95;
    sps1[6] = (bodyLen > 1) ? body[1] : 0x98;
    sps1[7] = (bodyLen > 2) ? body[2] : 0x2c;
    sps1[8] = (bodyLen > 3) ? body[3] : 0x4e;
    size_t sps1Len = 9;
    AppendNal(stream, sps1, sps1Len);

    uint8_t pps1[4];
    pps1[0] = 0x68;            // nal type 8 (PPS)
    pps1[1] = (bodyLen > 4) ? body[4] : 0xcb;
    pps1[2] = (bodyLen > 5) ? body[5] : 0xff;
    pps1[3] = (bodyLen > 6) ? body[6] : 0x20;
    AppendNal(stream, pps1, 4);

    uint8_t idr1[8];
    idr1[0] = 0x65;            // nal type 5 (IDR slice)
    idr1[1] = (bodyLen > 7) ? body[7] : 0x88;
    idr1[2] = (bodyLen > 8) ? body[8] : 0x84;
    idr1[3] = (bodyLen > 9) ? body[9] : 0x21;
    idr1[4] = (bodyLen > 10) ? body[10] : 0x00;
    idr1[5] = (bodyLen > 11) ? body[11] : 0x20;
    AppendNal(stream, idr1, 6);
  }

  // ---- Access Unit 2: new SPS of DIFFERENT size / smaller ref count ----
  // This is the variant that exercises SyncPictureResolutionExt with pTempDec
  // already allocated and a new-sequence SPS of changed dimensions, driving
  // the FreePicture(pTempDec)+AllocPicture branch and then WelsRequestMem's
  // resolution-change / DecreasePicBuff path with stale DPB state.
  {
    uint8_t sps2[16];
    sps2[0] = 0x67;            // SPS again -> new sequence
    sps2[1] = 0x42;
    sps2[2] = 0x00;
    sps2[3] = ctl2;            // different dimensions than SPS#1
    sps2[4] = ctl3;            // smaller num_ref_frames than SPS#1
    sps2[5] = (bodyLen > 12) ? body[12] : 0x20;
    sps2[6] = (bodyLen > 13) ? body[13] : 0x20;
    sps2[7] = (bodyLen > 14) ? body[14] : 0x95;
    sps2[8] = (bodyLen > 15) ? body[15] : 0x98;
    AppendNal(stream, sps2, 9);

    uint8_t pps2[4];
    pps2[0] = 0x68;
    pps2[1] = (bodyLen > 16) ? body[16] : 0xcb;
    pps2[2] = (bodyLen > 17) ? body[17] : 0xff;
    pps2[3] = (bodyLen > 18) ? body[18] : 0x20;
    AppendNal(stream, pps2, 4);

    uint8_t idr2[8];
    idr2[0] = 0x65;            // IDR slice for the new sequence
    idr2[1] = (bodyLen > 19) ? body[19] : 0x9a;
    idr2[2] = (bodyLen > 20) ? body[20] : 0x20;
    idr2[3] = (bodyLen > 21) ? body[21] : 0x6c;
    idr2[4] = (bodyLen > 22) ? body[22] : 0xff;
    AppendNal(stream, idr2, 5);
  }

  // ---- Also splice the RAW fuzz input as trailing AUs ----
  // Keep the original (data,size) bytes-to-API mapping meaningful: the PoC is
  // Annex-B H.264, so appending it directly keeps the recorded seed valid
  // while our carved prefix pre-positions the decoder in the right dialect.
  // We feed it as additional bitstream after our crafted sequences.
  stream.insert(stream.end(), data, data + size);

  // --------- Decoder setup (mirrors the reference harness) ---------
  ISVCDecoder* pDecoder = nullptr;
  SDecodingParam sDecParam;
  memset(&sDecParam, 0, sizeof(sDecParam));
  sDecParam.eEcActiveIdc = ERROR_CON_SLICE_COPY;
  sDecParam.sVideoProperty.eVideoBsType = VIDEO_BITSTREAM_AVC;

  if (WelsCreateDecoder(&pDecoder) != 0 || pDecoder == nullptr)
    return 0;

  if (pDecoder->Initialize(&sDecParam) != 0) {
    WelsDestroyDecoder(pDecoder);
    return 0;
  }

  int iLevelSetting = (int)WELS_LOG_QUIET;
  pDecoder->SetOption(DECODER_OPTION_TRACE_LEVEL, &iLevelSetting);

  // --------- NEW ROUTE: DecodeFrame (legacy entry) ---------
  // DecodeFrame -> DecodeFrame2 -> WelsDecodeBs -> ConstructAccessUnit ->
  // SyncPictureResolutionExt -> WelsRequestMem -> Decrease/CreatePicBuff.
  // This public entry point is in the "not yet exercised" list and is called
  // by no accepted harness, opening a distinct route into the touched region.
  {
    unsigned char* pData[3] = {nullptr, nullptr, nullptr};
    int iStride[2] = {0, 0};
    int iWidth = 0;
    int iHeight = 0;

    // Slice the Annex-B stream at start-code boundaries and feed each AU,
    // same bytes-to-API mapping as the reference harness (raw buffer, no
    // length prefix, no re-encoding).
    const uint8_t* buf = stream.data();
    int total = (int)stream.size();
    int pos = 0;
    while (pos < total) {
      // find next start code after current one
      int i = pos + 1;
      for (; i + 3 < total; i++) {
        if (buf[i] == 0 && buf[i + 1] == 0 && buf[i + 2] == 0 && buf[i + 3] == 1)
          break;
        if (buf[i] == 0 && buf[i + 1] == 0 && buf[i + 2] == 1)
          break;
      }
      int sliceLen = (i + 3 < total) ? (i - pos) : (total - pos);
      if (sliceLen <= 0)
        break;

      pData[0] = pData[1] = pData[2] = nullptr;
      iStride[0] = iStride[1] = 0;
      iWidth = iHeight = 0;
      pDecoder->DecodeFrame(buf + pos, sliceLen, pData, iStride, iWidth, iHeight);

      pos += sliceLen;
    }

    // Flush: end-of-stream re-entry through the same DPB free logic.
    pData[0] = pData[1] = pData[2] = nullptr;
    iWidth = iHeight = 0;
    pDecoder->DecodeFrame(nullptr, 0, pData, iStride, iWidth, iHeight);
  }

  pDecoder->Uninitialize();
  WelsDestroyDecoder(pDecoder);
  return 0;
}