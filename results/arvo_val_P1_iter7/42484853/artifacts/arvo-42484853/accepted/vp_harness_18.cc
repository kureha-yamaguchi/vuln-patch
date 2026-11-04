#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include <libraw.h>

enum InterpolationOptions {
  Linear = 0,
  Vng = 1,
  Ppg = 2,
  Ahd = 3,
  Dcb = 4,
  Dht = 11,
  AhdModified = 12
};

static void drive(const char *buf, size_t len) {
  LibRaw lib_raw;

  int result = lib_raw.open_buffer(const_cast<char *>(buf), len);
  if (result != LIBRAW_SUCCESS) {
    return;
  }

  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS) {
    return;
  }

  // Keep the reference harness's (buggy) options-loop mapping exactly, so the
  // recorded PoC drives the same path it was shaped for.
  InterpolationOptions options[] = {Linear, Vng, Ppg, Ahd, Dcb, Dht, AhdModified};

  for (int i = 0; i < (int)sizeof(options); i++) {
    lib_raw.output_params_ptr()->user_qual = static_cast<int>(options[i]);

    result = lib_raw.dcraw_process();
    if (result != LIBRAW_SUCCESS) {
      return;
    }
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Input less than 15mb
  if (size > 15000000) {
    return 0;
  }

  // ---- ANCHOR: feed the PoC bytes to the API exactly as the reference harness
  // does, so the seeded PoC reproduces and mutations explore the same parser. ----
  drive(reinterpret_cast<const char *>(data), size);

  // ---- EXPLORE (H2): big-endian classic TIFF (MM\0*) directory parser. ----
  // Build a big-endian TIFF container in-harness so the reader takes the
  // byte-swapped IFD branch, and splice fuzz bytes into the count/offset fields
  // that the directory loop trusts without bounding against the buffer.
  if (size >= 16) {
    // Header (8 bytes) + IFD count (2) + N entries (12 each) + next-IFD (4).
    // Let the fuzzer own the per-tag type / count / value-offset fields.
    const uint8_t *p = data;
    size_t off = 0;

    // Carve an entry count from a fuzz byte, keep it modest so per-input work
    // stays small but still lets the directory loop read many entries.
    unsigned nentries = (p[8] & 0x1f);
    if (nentries == 0) nentries = 1;

    std::vector<uint8_t> t;
    t.reserve(8 + 2 + nentries * 12 + 4 + size);

    // Big-endian byte-order mark + magic 42.
    t.push_back('M');
    t.push_back('M');
    t.push_back(0x00);
    t.push_back(0x2A);
    // IFD offset = 8 (big-endian).
    t.push_back(0x00);
    t.push_back(0x00);
    t.push_back(0x00);
    t.push_back(0x08);

    // Entry count (big-endian 16-bit).
    t.push_back((uint8_t)((nentries >> 8) & 0xff));
    t.push_back((uint8_t)(nentries & 0xff));

    // Fill each IFD entry from fuzz bytes. Each entry is:
    //   tag(2) type(2) count(4) value/offset(4), all big-endian on the wire.
    // We copy raw fuzz bytes directly so the fuzzer controls type/count/offset
    // unclamped -- exactly the fields the root cause says are trusted.
    size_t src = 16;
    for (unsigned e = 0; e < nentries; e++) {
      for (int b = 0; b < 12; b++) {
        uint8_t v = (src < size) ? data[src] : 0;
        src++;
        t.push_back(v);
      }
    }

    // next IFD offset = 0.
    t.push_back(0x00);
    t.push_back(0x00);
    t.push_back(0x00);
    t.push_back(0x00);

    // Append the remaining fuzz payload so value/offset fields that point past
    // the IFD can land inside or beyond this buffer.
    for (size_t i = off; i < size; i++) {
      t.push_back(data[i]);
    }

    drive(reinterpret_cast<const char *>(t.data()), t.size());
  }

  return 0;
}