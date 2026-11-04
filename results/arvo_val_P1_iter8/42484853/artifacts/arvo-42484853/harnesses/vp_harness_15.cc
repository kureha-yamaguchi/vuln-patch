/*  Licensed under the Apache License, Version 2.0 */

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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  // Input less than 15mb
  if (size > 15000000) {
    return 0;
  }

  // ---- Anchor: feed the PoC bytes to the API exactly as the reference harness does.
  {
    LibRaw lib_raw;

    int result = lib_raw.open_buffer(
        const_cast<char*>(reinterpret_cast<const char*>(data)), size);
    if (result == LIBRAW_SUCCESS) {
      result = lib_raw.unpack();
      if (result == LIBRAW_SUCCESS) {
        InterpolationOptions options[] = {Linear, Vng,  Ppg,        Ahd,
                                          Dcb,    Dht,  AhdModified};
        for (unsigned i = 0; i < sizeof(options) / sizeof(options[0]); i++) {
          lib_raw.output_params_ptr()->user_qual = static_cast<int>(options[i]);
          result = lib_raw.dcraw_process();
          if (result != LIBRAW_SUCCESS) {
            break;
          }
        }
      }
    }
  }

  // ---- Exploration H2: build a big-endian "MM" TIFF container and splice the
  // fuzzer-controlled bytes into the IFD fields, so the MM decode branch is
  // exercised with attacker-controlled count/offset fields.
  if (size >= 8) {
    // Construct a big-endian TIFF header. The body after the 8-byte header is
    // the fuzzer payload verbatim, so the fuzzer owns the big-endian IFD entry
    // count and entry type/count/offset fields.
    std::string mm;
    mm.reserve(size + 8);
    // Magic: 'MM' + 0x002A (big-endian version).
    mm.push_back('M');
    mm.push_back('M');
    mm.push_back('\x00');
    mm.push_back('\x2A');
    // Big-endian 4-byte offset to the first IFD = 8 (immediately after header).
    mm.push_back('\x00');
    mm.push_back('\x00');
    mm.push_back('\x00');
    mm.push_back('\x08');
    // Append the fuzzer bytes (skip their original 4-byte endianness/magic so
    // the spliced body begins at the IFD, driven by the fuzzer's own bytes).
    mm.append(reinterpret_cast<const char*>(data) + 4,
              size - 4);

    LibRaw lib_raw;
    int result = lib_raw.open_buffer(
        const_cast<char*>(mm.data()), mm.size());
    if (result == LIBRAW_SUCCESS) {
      result = lib_raw.unpack();
      if (result == LIBRAW_SUCCESS) {
        InterpolationOptions options[] = {Linear, Vng,  Ppg,        Ahd,
                                          Dcb,    Dht,  AhdModified};
        for (unsigned i = 0; i < sizeof(options) / sizeof(options[0]); i++) {
          lib_raw.output_params_ptr()->user_qual = static_cast<int>(options[i]);
          result = lib_raw.dcraw_process();
          if (result != LIBRAW_SUCCESS) {
            break;
          }
        }
      }
    }
  }

  return 0;
}