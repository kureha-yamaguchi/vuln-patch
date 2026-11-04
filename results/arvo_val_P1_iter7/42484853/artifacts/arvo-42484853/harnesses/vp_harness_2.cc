#include <stddef.h>
#include <stdint.h>
#include <string>
#include <libraw.h>

#include <cstring>
#include <vector>

enum InterpolationOptions {
  Linear = 0,
  Vng = 1,
  Ppg = 2,
  Ahd = 3,
  Dcb = 4,
  Dht = 11,
  AhdModified = 12
};

// Same table as the reference harness, at file scope so it lives in global
// storage.
static const InterpolationOptions k_options[] = {
    Linear, Vng, Ppg, Ahd, Dcb, Dht, AhdModified};

// Drive one buffer through the full decode pipeline exactly the way the
// reference harness does: open_buffer -> unpack -> dcraw_process across
// every interpolation mode. The PoC bytes are passed through unchanged so
// the recorded crash remains reachable on the vulnerable build.
static void run_pipeline(const uint8_t *buf, size_t len) {
  if (len > 15000000) {
    return;
  }

  LibRaw lib_raw;

  int result = lib_raw.open_buffer(
      const_cast<char *>(reinterpret_cast<const char *>(buf)), len);
  if (result != LIBRAW_SUCCESS) {
    return;
  }

  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS) {
    return;
  }

  for (size_t i = 0; i < sizeof(k_options) / sizeof(k_options[0]); i++) {
    lib_raw.output_params_ptr()->user_qual = static_cast<int>(k_options[i]);

    result = lib_raw.dcraw_process();
    if (result != LIBRAW_SUCCESS) {
      return;
    }
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // ---- ANCHOR ----------------------------------------------------------
  // Feed the raw fuzz bytes to the exact same API path the reference
  // harness uses. The recorded PoC (little-endian II*\0 TIFF) is a valid
  // seed here and will reproduce the original global-buffer-overflow when
  // it mutates the unbounded count/offset fields.
  run_pipeline(data, size);

  // ---- EXPLORE: H2, big-endian (MM\0*) classic TIFF branch -------------
  // The LE path reads per-tag count/offset fields without bounding them
  // against the file size. The byte-swapped (big-endian) directory parser
  // repeats the identical trust-the-count assumption in a separate code
  // path. To force the library down that branch we rebuild the same input
  // as a big-endian TIFF container: emit a fixed "MM\0*" header plus a
  // big-endian IFD offset, then splice the fuzz-controlled bytes into the
  // IFD/tag region so the big-endian parser sees fuzzer-owned count and
  // value/offset fields in big-endian order.
  //
  // The whole byte range stays fuzzer-controlled: we carve nothing to a
  // "safe" value, we only rewrite the byte-order mark/magic so the
  // big-endian branch is taken from the first execution.
  if (size >= 8) {
    std::vector<uint8_t> be(data, data + size);

    // Byte-order mark: 'M' 'M' -> big endian.
    be[0] = 'M';
    be[1] = 'M';
    // Magic 42 in big-endian layout: 0x00 0x2A.
    be[2] = 0x00;
    be[3] = 0x2A;
    // Leave the IFD offset (bytes 4..7) under fuzzer control so it can
    // point anywhere into or past the buffer; the big-endian parser must
    // read it byte-swapped. We do not clamp it.

    run_pipeline(be.data(), be.size());
  }

  // ---- EXPLORE: construct a minimal big-endian TIFF scaffold ----------
  // When the fuzzer has not yet discovered a usable layout, build a tiny
  // well-formed big-endian container ourselves and hand the fuzzer the
  // fields that matter (tag count, per-tag type/count/value), so it starts
  // already inside the MM\0* dialect instead of having to synthesise the
  // whole header. The header is fixed; everything after the IFD offset is
  // spliced from the fuzz bytes.
  if (size >= 4) {
    // 8-byte header + at least one IFD (2-byte count + 12-byte entry +
    // 4-byte next-offset). We append fuzz bytes into the entry so count,
    // type and value/offset are all fuzzer-owned, big-endian.
    std::vector<uint8_t> t;
    t.reserve(32 + size);

    // TIFF header (big endian).
    t.push_back('M');
    t.push_back('M');
    t.push_back(0x00);
    t.push_back(0x2A);
    // IFD offset = 8 (big endian 00 00 00 08).
    t.push_back(0x00);
    t.push_back(0x00);
    t.push_back(0x00);
    t.push_back(0x08);

    // IFD entry count (big endian): take from fuzz bytes so the loop bound
    // is attacker-controlled.
    t.push_back(data[0]);
    t.push_back(data[1]);

    // One (or the declared count of) 12-byte entries, filled straight from
    // the remaining fuzz bytes: tag(2) type(2) count(4) value/offset(4).
    // These carry the per-tag type and value-count fields and the
    // value/offset pointer -- the exact fields the big-endian parser trusts
    // without a bound check.
    for (size_t i = 2; i < size; i++) {
      t.push_back(data[i]);
    }
    // Ensure there is at least a full entry + next-IFD-offset so the parser
    // actually enters the tag loop.
    while (t.size() < 8 + 2 + 12 + 4) {
      t.push_back(0x00);
    }

    run_pipeline(t.data(), t.size());
  }

  return 0;
}