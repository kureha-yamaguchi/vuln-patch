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

// Run the full libraw pipeline on a buffer exactly the way the reference
// harness does: open_buffer -> unpack -> dcraw_process across all qual modes.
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

  InterpolationOptions options[] = {Linear, Vng, Ppg, Ahd,
                                    Dcb,    Dht, AhdModified};

  for (int i = 0; i < (int)(sizeof(options) / sizeof(options[0])); i++) {
    lib_raw.output_params_ptr()->user_qual = static_cast<int>(options[i]);

    result = lib_raw.dcraw_process();
    if (result != LIBRAW_SUCCESS) {
      return;
    }
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size > 15000000) {
    return 0;
  }

  // ---- ANCHOR ----
  // Feed the raw bytes to the API exactly as the reference harness does.
  // This keeps the recorded little-endian ("II") PoC a valid crashing seed.
  try {
    run_pipeline(data, size);
  } catch (...) {
    return 0;
  }

  // ---- EXPLORE: H2 big-endian ("MM") TIFF route ----
  // Build a big-endian TIFF container around the SAME fuzz payload so the
  // parser takes the byte-swapping MM branch. We byte-swap any little-endian
  // TIFF header into big-endian form and re-splice the fuzz body, giving the
  // MM decode path the unchecked count/offset fields to iterate over.
  if (size >= 8) {
    // Only bother if this looks like (or can be coerced into) a TIFF.
    // Copy the original bytes, then flip the byte-order mark and swap the
    // 16/32-bit header fields so the MM path parses the same structure.
    std::string be;
    be.assign(reinterpret_cast<const char *>(data), size);

    // Force big-endian magic: 4D 4D 00 2A
    be[0] = 0x4D;
    be[1] = 0x4D;
    be[2] = 0x00;
    be[3] = 0x2A;

    // The original PoC stored the 32-bit IFD offset little-endian at [4..7].
    // Rewrite it big-endian so the MM parser reads the same numeric offset.
    {
      uint32_t ifd_off = (uint32_t)(uint8_t)data[4] |
                         ((uint32_t)(uint8_t)data[5] << 8) |
                         ((uint32_t)(uint8_t)data[6] << 16) |
                         ((uint32_t)(uint8_t)data[7] << 24);
      be[4] = (char)((ifd_off >> 24) & 0xFF);
      be[5] = (char)((ifd_off >> 16) & 0xFF);
      be[6] = (char)((ifd_off >> 8) & 0xFF);
      be[7] = (char)(ifd_off & 0xFF);

      // If the IFD offset points inside the buffer, swap the entry-count
      // (16-bit) and each 12-byte entry's type/count/value header fields to
      // big-endian so the MM branch iterates the same directory structure
      // with the same (unchecked) counts.
      if (ifd_off + 2 <= size) {
        size_t p = ifd_off;
        uint16_t nentries = (uint16_t)((uint8_t)data[p] |
                                       ((uint8_t)data[p + 1] << 8));
        be[p] = (char)((nentries >> 8) & 0xFF);
        be[p + 1] = (char)(nentries & 0xFF);

        size_t e = p + 2;
        for (uint16_t i = 0; i < nentries; i++) {
          if (e + 12 > size) break;
          // tag (2) big-endian
          {
            uint16_t tag = (uint16_t)((uint8_t)data[e] |
                                      ((uint8_t)data[e + 1] << 8));
            be[e] = (char)((tag >> 8) & 0xFF);
            be[e + 1] = (char)(tag & 0xFF);
          }
          // type (2) big-endian
          {
            uint16_t typ = (uint16_t)((uint8_t)data[e + 2] |
                                      ((uint8_t)data[e + 3] << 8));
            be[e + 2] = (char)((typ >> 8) & 0xFF);
            be[e + 3] = (char)(typ & 0xFF);
          }
          // count (4) big-endian
          {
            uint32_t cnt = (uint32_t)(uint8_t)data[e + 4] |
                           ((uint32_t)(uint8_t)data[e + 5] << 8) |
                           ((uint32_t)(uint8_t)data[e + 6] << 16) |
                           ((uint32_t)(uint8_t)data[e + 7] << 24);
            be[e + 4] = (char)((cnt >> 24) & 0xFF);
            be[e + 5] = (char)((cnt >> 16) & 0xFF);
            be[e + 6] = (char)((cnt >> 8) & 0xFF);
            be[e + 7] = (char)(cnt & 0xFF);
          }
          // value/offset (4) big-endian
          {
            uint32_t v = (uint32_t)(uint8_t)data[e + 8] |
                         ((uint32_t)(uint8_t)data[e + 9] << 8) |
                         ((uint32_t)(uint8_t)data[e + 10] << 16) |
                         ((uint32_t)(uint8_t)data[e + 11] << 24);
            be[e + 8] = (char)((v >> 24) & 0xFF);
            be[e + 9] = (char)((v >> 16) & 0xFF);
            be[e + 10] = (char)((v >> 8) & 0xFF);
            be[e + 11] = (char)(v & 0xFF);
          }
          e += 12;
        }
      }
    }

    try {
      run_pipeline(reinterpret_cast<const uint8_t *>(be.data()), be.size());
    } catch (...) {
      return 0;
    }
  }

  return 0;
}