/*  Copyright 2020 Google Inc.
    Licensed under the Apache License, Version 2.0 (the "License"); */

#include <stddef.h>
#include <stdint.h>

#include <string>

#include <libraw.h>

// H2: big-endian (MM\0*) TIFF IFD parser variant.
//
// Byte-to-API mapping is kept IDENTICAL to the reference harness:
//   open_buffer(data, size) on the raw (data,size) with no prefix consumed,
//   then unpack(), then dcraw_process() across interpolation modes.
// This preserves the recorded PoC as a valid seed (it is passed through
// verbatim). Exploration is added AROUND that anchor: a second decode pass
// that re-drives the same parsed state through additional entry points so the
// fuzzer's mutations (e.g. flipping II->MM and byte-order fields) exercise the
// big-endian directory-reading path.

enum InterpolationOptions {
  Linear = 0,
  Vng = 1,
  Ppg = 2,
  Ahd = 3,
  Dcb = 4,
  Dht = 11,
  AhdModified = 12
};

static void drive_once(const uint8_t *data, size_t size) {
  LibRaw lib_raw;

  // EXACT same mapping as the reference harness: raw bytes -> open_buffer.
  int result = lib_raw.open_buffer(
      const_cast<char *>(reinterpret_cast<const char *>(data)), size);
  if (result != LIBRAW_SUCCESS) {
    return;
  }

  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS) {
    return;
  }

  // Exercise the thumbnail path too (another TIFF/IFD-driven reader) before
  // the interpolation loop; errors are ignored so we stay on the deep path.
  lib_raw.unpack_thumb();

  InterpolationOptions options[] = {Linear, Vng, Ppg, Ahd, Dcb, Dht,
                                    AhdModified};
  // NOTE: iterate over element count, not sizeof(array) (reference harness bug).
  for (size_t i = 0; i < sizeof(options) / sizeof(options[0]); i++) {
    lib_raw.output_params_ptr()->user_qual = static_cast<int>(options[i]);
    result = lib_raw.dcraw_process();
    if (result != LIBRAW_SUCCESS) {
      return;
    }
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // Input less than 15mb (same guard as reference harness).
  if (size > 15000000) {
    return 0;
  }

  // Anchor: feed the PoC bytes through verbatim, exactly as the reference
  // harness does. This is what makes the recorded PoC a valid seed and
  // reproduces the original crash path.
  drive_once(data, size);

  // Exploration for H2 (big-endian MM\0* branch):
  // Build a big-endian classic TIFF container in-harness, splicing the fuzz
  // bytes into the fields that matter (IFD offset, per-tag type/count/value),
  // so the fuzzer starts INSIDE the MM dialect rather than having to discover
  // it. Controlling fields are taken straight from the fuzz bytes and NOT
  // clamped to safe values, so the big-endian directory reader can be driven
  // to index a value array past the buffer.
  if (size >= 16) {
    // Header (8 bytes) + one IFD: count(2) + N*12 entry + next(4).
    // Use a single entry whose count/offset come from fuzz bytes.
    const size_t kHeader = 8;
    const size_t kEntry = 12;
    const size_t kIfd = 2 + kEntry + 4;  // 18
    size_t total = kHeader + kIfd;

    std::string buf;
    buf.resize(total, 0);
    unsigned char *p = reinterpret_cast<unsigned char *>(&buf[0]);

    // Big-endian magic: 'MM' 0x00 0x2A
    p[0] = 'M';
    p[1] = 'M';
    p[2] = 0x00;
    p[3] = 0x2A;
    // IFD offset = 8 (big-endian).
    p[4] = 0x00;
    p[5] = 0x00;
    p[6] = 0x00;
    p[7] = 0x08;

    unsigned char *ifd = p + kHeader;
    // entry count = 1 (big-endian).
    ifd[0] = 0x00;
    ifd[1] = 0x01;

    unsigned char *e = ifd + 2;
    // tag id (big-endian) from fuzz bytes.
    e[0] = data[0];
    e[1] = data[1];
    // field type (big-endian) from fuzz bytes.
    e[2] = data[2];
    e[3] = data[3];
    // value count (big-endian, 4 bytes) straight from fuzz bytes -- the
    // controlling field, deliberately unbounded.
    e[4] = data[4];
    e[5] = data[5];
    e[6] = data[6];
    e[7] = data[7];
    // value/offset (big-endian, 4 bytes) straight from fuzz bytes -- points
    // into or beyond the buffer, also unbounded.
    e[8] = data[8];
    e[9] = data[9];
    e[10] = data[10];
    e[11] = data[11];

    // next IFD offset (4 bytes) from fuzz bytes.
    unsigned char *nxt = e + 12;
    nxt[0] = data[12];
    nxt[1] = data[13];
    nxt[2] = data[14];
    nxt[3] = data[15];

    // Append the remaining fuzz bytes as trailing payload so value/offset
    // fields that point just past the structured header land in fuzz-controlled
    // (but still bounded-allocation) territory, letting mismatched counts run
    // off the end.
    if (size > 16) {
      buf.append(reinterpret_cast<const char *>(data + 16), size - 16);
    }

    drive_once(reinterpret_cast<const uint8_t *>(buf.data()), buf.size());
  }

  return 0;
}