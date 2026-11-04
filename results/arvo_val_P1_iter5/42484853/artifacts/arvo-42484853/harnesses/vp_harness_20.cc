#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <libraw.h>

// H5: big-endian IFD parse path.
//
// The reference harness feeds (data, size) straight to open_buffer. The
// recorded PoC is a little-endian ('II' 0x2A 0x00) classic TIFF. Here we
// build a big-endian ('MM' 0x00 0x2A) TIFF container in the harness, splice
// the fuzz bytes into the IFD entry fields (counts/offsets that the parser
// trusts), and feed the whole thing to open_buffer -> unpack.
//
// The controlling count/offset fields are carved from the fuzz bytes and NOT
// clamped, so the big-endian IFD fetch path sees attacker-controlled
// (byte-swapped) count/offset values and indexes arrays sized elsewhere.
//
// We also take a NEW ROUTE deeper than the accepted set: after unpack we call
// get_decoder_info() and thumbOK() (public entry points not in the already-
// called list) so that on the fixed build the fuzzer continues exploring the
// big-endian parsed state.

// Helpers to emit big-endian integers.
static void put16be(std::string &b, uint16_t v) {
  b.push_back((char)((v >> 8) & 0xff));
  b.push_back((char)(v & 0xff));
}
static void put32be(std::string &b, uint32_t v) {
  b.push_back((char)((v >> 24) & 0xff));
  b.push_back((char)((v >> 16) & 0xff));
  b.push_back((char)((v >> 8) & 0xff));
  b.push_back((char)(v & 0xff));
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size > 15000000) {
    return 0;
  }
  if (size < 16) {
    return 0;
  }

  // Carve the controlling fields explicitly from the fuzz bytes; give the
  // fuzzer the whole range of each (no clamping to "safe" values).
  size_t pos = 0;
  auto rd16 = [&](void) -> uint16_t {
    uint16_t v = 0;
    if (pos + 1 < size) v = (uint16_t)((data[pos] << 8) | data[pos + 1]);
    pos += 2;
    return v;
  };
  auto rd32 = [&](void) -> uint32_t {
    uint32_t v = 0;
    if (pos + 3 < size)
      v = (uint32_t)((data[pos] << 24) | (data[pos + 1] << 16) |
                     (data[pos + 2] << 8) | data[pos + 3]);
    pos += 4;
    return v;
  };

  uint16_t num_entries   = rd16();              // directory entry count
  uint16_t strip_count   = rd16();              // StripOffsets count
  uint16_t bps_count     = rd16();              // BitsPerSample count
  uint16_t spp           = rd16();              // SamplesPerPixel value
  uint32_t width         = rd32();              // ImageWidth
  uint32_t height        = rd32();              // ImageLength

  const uint8_t *payload = data + pos;
  size_t payload_len = (pos <= size) ? (size - pos) : 0;

  // Build a big-endian ('MM' 0x00 0x2A) classic TIFF container.
  std::string tiff;
  tiff.push_back('M');
  tiff.push_back('M');
  put16be(tiff, 0x002A);      // big-endian magic 42
  put32be(tiff, 8);           // offset to first IFD

  // IFD at offset 8.
  // Keep a sane number of real entries we emit so we don't walk off our own
  // buffer, but hand the parser a DECLARED count carved from the fuzzer.
  const uint16_t declared = num_entries;
  put16be(tiff, declared);    // declared directory entry count (unchecked)

  // We will actually append a handful of concrete entries; the parser's own
  // loop over `declared` entries drives the big-endian fetch path.
  auto put_entry = [&](uint16_t tag, uint16_t type, uint32_t count,
                       uint32_t value) {
    put16be(tiff, tag);
    put16be(tiff, type);
    put32be(tiff, count);
    put32be(tiff, value);
  };

  // ImageWidth (256), SHORT
  put_entry(256, 3, 1, (width << 16));
  // ImageLength (257), SHORT
  put_entry(257, 3, 1, (height << 16));
  // BitsPerSample (258), SHORT, attacker-controlled count/offset.
  put_entry(258, 3, bps_count, rd32());
  // Compression (259) = 1 (none)
  put_entry(259, 3, 1, (uint32_t)(1u << 16));
  // PhotometricInterpretation (262) = 2
  put_entry(262, 3, 1, (uint32_t)(2u << 16));
  // StripOffsets (273), LONG, attacker-controlled count/offset.
  put_entry(273, 4, strip_count, rd32());
  // SamplesPerPixel (277), SHORT
  put_entry(277, 3, 1, (uint32_t)(((uint32_t)spp) << 16));
  // RowsPerStrip (278), LONG, attacker-controlled.
  put_entry(278, 4, 1, rd32());
  // StripByteCounts (279), LONG, attacker-controlled count/offset.
  put_entry(279, 4, strip_count, rd32());
  // ColorMap (320), SHORT, attacker-controlled count/offset.
  put_entry(320, 3, rd32(), rd32());
  // Next-IFD offset carved from fuzzer (0 normally terminates).
  put32be(tiff, rd32());

  // Append the remaining fuzz payload so count/offset fields that point
  // further into the file land on fuzzer-controlled bytes.
  if (payload_len) {
    tiff.append(reinterpret_cast<const char *>(payload), payload_len);
  }

  LibRaw lib_raw;

  int result = lib_raw.open_buffer(const_cast<char *>(tiff.data()),
                                   tiff.size());
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  // NEW ROUTE: public entry points not in the accepted call set, driven on
  // the big-endian parsed state before we reach the heavy unpack path.
  const char *dec = lib_raw.unpack_function_name();
  if (dec) {
    // force a read of the string to exercise metadata derived from the IFD
    (void)strlen(dec);
  }

  libraw_decoder_info_t dinfo;
  memset(&dinfo, 0, sizeof(dinfo));
  lib_raw.get_decoder_info(&dinfo);

  (void)lib_raw.thumbOK();

  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  lib_raw.raw2image();

  return 0;
}