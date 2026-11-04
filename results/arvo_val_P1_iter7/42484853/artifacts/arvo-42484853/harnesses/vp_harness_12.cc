/*  Copyright 2020 Google Inc.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
*/

#include <stddef.h>
#include <stdint.h>

#include <string>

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

// Run the reference harness's exact byte-to-API mapping on a buffer.
static void run_pipeline(const char *buf, size_t size) {
  LibRaw lib_raw;

  int result = lib_raw.open_buffer(const_cast<char *>(buf), size);
  if (result != LIBRAW_SUCCESS) {
    return;
  }

  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS) {
    return;
  }

  InterpolationOptions options[] = {Linear, Vng, Ppg, Ahd,
                                    Dcb, Dht, AhdModified};

  for (int i = 0; i < (int)(sizeof(options) / sizeof(options[0])); i++) {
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

  // ANCHOR: feed the raw bytes to the API exactly as the reference harness
  // does. For the recorded PoC (II*\0 little-endian TIFF) this reproduces the
  // original crash path through the LE IFD parser.
  run_pipeline(reinterpret_cast<const char *>(data), size);

  // EXPLORE H2: big-endian IFD parser (MM\0* branch).
  //
  // The same count/offset fields in an IFD entry are read with a byte-swapped
  // decode on the big-endian path. A fix on the little-endian path may not
  // cover the swapped branch. To drive the library into that branch we build a
  // container whose header forces the MM\0* dialect, then splice the fuzzed
  // bytes into the fields that matter (IFD offset, per-tag type/count/value),
  // leaving those fields fully fuzzer-controlled so a count/offset can point
  // past the end of the buffer.
  //
  // We only attempt this when there is enough payload to work with, and we
  // keep the little-endian anchor above intact so the seed PoC still fires.
  if (size >= 8) {
    // Reconstruct a big-endian-headed copy of the input. The simplest route
    // that keeps the fuzzer in control of the IFD fields is: take the original
    // bytes and overwrite only the byte-order mark and magic with the
    // big-endian values, leaving everything after the header (the offset and
    // all IFD entry fields) exactly as the fuzzer produced them, now
    // interpreted in big-endian order.
    std::string be;
    be.assign(reinterpret_cast<const char *>(data), size);

    // Force 'MM' byte-order mark and magic 42 in big-endian layout: 00 2A.
    be[0] = 'M';
    be[1] = 'M';
    be[2] = 0x00;
    be[3] = 0x2A;
    // Bytes [4..7] remain the fuzzer-controlled 4-byte IFD offset, now read
    // big-endian. Everything beyond is the fuzzer-owned IFD body: entry count,
    // and per-tag type / count / value-or-offset fields, all decoded on the
    // swapped path.

    run_pipeline(be.data(), be.size());
  }

  // Additionally give the fuzzer a direct lever on a minimal big-endian TIFF
  // whose IFD body is taken wholesale from the fuzz bytes. This lets mutations
  // place an out-of-range count/offset in the very first entry of the
  // big-endian directory with minimal structural overhead.
  if (size >= 10) {
    // Carve a tag/type/count/value tuple from the fuzz bytes but leave their
    // ranges unclamped: the fuzzer owns them entirely.
    std::string t;
    // Big-endian classic TIFF header, IFD at offset 8.
    const unsigned char hdr[8] = {'M', 'M', 0x00, 0x2A, 0x00, 0x00, 0x00, 0x08};
    t.assign(reinterpret_cast<const char *>(hdr), 8);
    // Append the fuzz bytes as the raw IFD region (entry count + entries +
    // out-of-line value arrays). These are decoded big-endian; a count or
    // value/offset field that references beyond the buffer exercises the
    // unchecked array read on the swapped path.
    t.append(reinterpret_cast<const char *>(data), size);

    run_pipeline(t.data(), t.size());
  }

  return 0;
}