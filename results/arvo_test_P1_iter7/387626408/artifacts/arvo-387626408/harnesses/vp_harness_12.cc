#include <cstddef>
#include <cstdint>

#include <opencv2/opencv.hpp>
#include <fuzzer/FuzzedDataProvider.h>

#include <vector>
#include <cstring>

namespace {

// Build a PNG/APNG container with fuzzer-controlled chunk lengths.
// We emit a fixed PNG signature and a valid IHDR (length 13 -> chunk.size 25),
// then splice fuzz-controlled ancillary chunks (acTL, fcTL, bKGD, PLTE, tRNS)
// whose DECLARED lengths come from the fuzz bytes, so readHeader's fixed-offset
// readers (p+8, p+12..p+33) can be driven past the allocated length+12 buffer.

static void put_be32(std::vector<uint8_t>& v, uint32_t x) {
  v.push_back((x >> 24) & 0xFF);
  v.push_back((x >> 16) & 0xFF);
  v.push_back((x >> 8) & 0xFF);
  v.push_back(x & 0xFF);
}

// Emit a chunk: [len][type4][data...][crc4]. We DO NOT recompute a real CRC;
// libpng's read path via OpenCV's read_chunk sizes the buffer from the declared
// length, which is what we want to probe. The declared length is fuzzer-owned
// and may be smaller than the actual data we append.
static void emit_chunk(std::vector<uint8_t>& out, uint32_t declared_len,
                       const char type[4], const uint8_t* data,
                       size_t data_len) {
  put_be32(out, declared_len);
  out.push_back((uint8_t)type[0]);
  out.push_back((uint8_t)type[1]);
  out.push_back((uint8_t)type[2]);
  out.push_back((uint8_t)type[3]);
  for (size_t i = 0; i < data_len; i++) out.push_back(data[i]);
  // trailing CRC placeholder (4 bytes)
  put_be32(out, 0);
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  FuzzedDataProvider fdp(data, size);

  // Carve control fields from the fuzz input; give libFuzzer the whole range.
  const uint8_t chunk_select = fdp.ConsumeIntegral<uint8_t>();
  // declared lengths for the ancillary chunks (fuzzer owns these - may be
  // shorter than the layout the readers assume).
  const uint32_t actl_declared = fdp.ConsumeIntegral<uint32_t>();
  const uint32_t fctl_declared = fdp.ConsumeIntegral<uint32_t>();
  const uint32_t bkgd_declared = fdp.ConsumeIntegral<uint32_t>();
  // IHDR width/height nibbles: modest so validateInputImageSize passes.
  const uint16_t w = (fdp.ConsumeIntegral<uint16_t>() % 64) + 1;
  const uint16_t h = (fdp.ConsumeIntegral<uint16_t>() % 64) + 1;
  const uint8_t bit_depth_sel = fdp.ConsumeIntegralInRange<uint8_t>(0, 1);
  const uint8_t color_type_sel = fdp.ConsumeIntegralInRange<uint8_t>(0, 1);

  // Remaining bytes are the raw payload spliced into the ancillary chunks
  // and used as the IDAT body.
  std::vector<uint8_t> payload = fdp.ConsumeRemainingBytes<uint8_t>();

  std::vector<uint8_t> png;
  png.reserve(payload.size() + 256);

  // PNG signature.
  static const uint8_t sig[8] = {0x89, 0x50, 0x4e, 0x47,
                                 0x0d, 0x0a, 0x1a, 0x0a};
  for (int i = 0; i < 8; i++) png.push_back(sig[i]);

  // IHDR: length must be 13 so m_chunkIHDR.size == 25 and the loop is entered.
  {
    uint8_t ihdr[13];
    ihdr[0] = (w >> 24) & 0xFF; ihdr[1] = (w >> 16) & 0xFF;
    ihdr[2] = (w >> 8) & 0xFF;  ihdr[3] = w & 0xFF;
    ihdr[4] = (h >> 24) & 0xFF; ihdr[5] = (h >> 16) & 0xFF;
    ihdr[6] = (h >> 8) & 0xFF;  ihdr[7] = h & 0xFF;
    ihdr[8] = bit_depth_sel ? 16 : 8;          // bit depth
    ihdr[9] = color_type_sel ? 6 : 2;          // color type (RGBA / RGB)
    ihdr[10] = 0;                              // compression
    ihdr[11] = 0;                              // filter
    ihdr[12] = 0;                              // interlace
    emit_chunk(png, 13, "IHDR", ihdr, 13);
  }

  // Helper payload source (bounded view into `payload`).
  const uint8_t* pdat = payload.empty() ? sig : payload.data();
  const size_t pdat_len = payload.size();

  // Emit fuzzer-selected ancillary chunks BEFORE IDAT. These exercise the
  // fcTL (p+12..p+33) and acTL (p+8/p+12, guarded by size==20) and bKGD (p+8)
  // fixed-offset readers in readHeader. The declared length is what read_chunk
  // uses to size the buffer; we deliberately append the full payload so a
  // SHORT declared length leaves the reader past the end.
  if (chunk_select & 0x01) {
    // acTL: num_frames at p+8, loop_count at p+12. readHeader guards with
    // chunk.size == 20, but we let the fuzzer vary declared length anyway.
    emit_chunk(png, actl_declared, "acTL", pdat,
               pdat_len < 20 ? pdat_len : 20);
  }
  if (chunk_select & 0x02) {
    // fcTL: reads through p+33 with NO size check. Short declared -> over-read.
    emit_chunk(png, fctl_declared, "fcTL", pdat,
               pdat_len < 26 ? pdat_len : 26);
  }
  if (chunk_select & 0x04) {
    // bKGD: reads 4-byte value at p+8 with no size check (the PoC's own site).
    emit_chunk(png, bkgd_declared, "bKGD", pdat,
               pdat_len < 6 ? pdat_len : 6);
  }
  if (chunk_select & 0x08) {
    // PLTE pushed into m_chunksInfo, re-walked during readData (H4 family).
    emit_chunk(png, fctl_declared, "PLTE", pdat,
               pdat_len < 12 ? pdat_len : 12);
  }
  if (chunk_select & 0x10) {
    emit_chunk(png, bkgd_declared, "tRNS", pdat,
               pdat_len < 6 ? pdat_len : 6);
  }

  // IDAT so that readHeader's chunk loop terminates and readData can run.
  emit_chunk(png, (uint32_t)pdat_len, "IDAT", pdat, pdat_len);

  // IEND.
  emit_chunk(png, 0, "IEND", nullptr, 0);

  // ---- Route 1 (NEW): multi-page / animation API path -------------------
  // imdecodemulti drives the same PNG chunk-parsing state (readHeader) through
  // a different public entry point than plain imdecode. This exercises the
  // APNG (acTL/fcTL) branches that single-image decode may skip.
  std::vector<cv::Mat> frames;
  bool multi_ok = false;
  try {
    multi_ok = cv::imdecodemulti(png, cv::IMREAD_UNCHANGED, frames);
  } catch (const cv::Exception&) {
  } catch (...) {
  }

  // ---- Route 2 (ANCHOR): the recorded crash's own entry point -----------
  // Drive the same bytes through imdecode last, so on the fixed build the
  // whole harness (including the new multi route above) still runs.
  cv::Mat single;
  try {
    single = cv::imdecode(png, cv::IMREAD_UNCHANGED);
  } catch (const cv::Exception&) {
  } catch (...) {
  }

  // ---- Metamorphic oracle ------------------------------------------------
  // For a stream both APIs accept, the single-image decode must match the
  // first frame of the multi-page decode in dimensions. Any correct
  // implementation that shares a header parser cannot disagree here.
  if (multi_ok && !frames.empty() && !single.empty()) {
    const cv::Mat& f0 = frames.front();
    if (!f0.empty()) {
      if (f0.cols != single.cols || f0.rows != single.rows) {
        fprintf(stderr,
                "[oracle:png_multi_vs_single_dims] imdecodemulti first frame "
                "%dx%d != imdecode %dx%d\n",
                f0.cols, f0.rows, single.cols, single.rows);
        std::abort();
      }
    }
  }

  return 0;
}