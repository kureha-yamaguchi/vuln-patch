#include <stddef.h>
#include <stdint.h>

#include <string>

#include <libraw.h>

// H2: big-endian IFD parser (MM\0*) sibling of the TIFF count/offset
// global-buffer-overflow. We keep the reference harness's exact
// byte-to-API mapping for the PoC (pass (data,size) verbatim to
// open_buffer, then unpack, then dcraw_process over the same options),
// so the recorded PoC remains a valid crashing seed. Around that anchor
// we additionally feed a second, big-endian-rewritten view of the same
// bytes to open a route through the MM\0* branch of the TIFF reader.

enum InterpolationOptions {
  Linear = 0,
  Vng = 1,
  Ppg = 2,
  Ahd = 3,
  Dcb = 4,
  Dht = 11,
  AhdModified = 12
};

static void run_pipeline(const uint8_t *buf, size_t size) {
  LibRaw lib_raw;

  int result = lib_raw.open_buffer(
      const_cast<char *>(reinterpret_cast<const char *>(buf)), size);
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
  // Input less than 15mb
  if (size > 15000000) {
    return 0;
  }

  // ---- ANCHOR: exact reference byte-to-API mapping for the PoC ----
  run_pipeline(data, size);

  // ---- EXPLORE H2: big-endian TIFF container around the same bytes ----
  // Only build the variant when there is a plausible TIFF header to
  // convert, and keep per-input work tiny.
  if (size >= 8 && size <= 2000000) {
    bool looks_tiff =
        (data[0] == 0x49 && data[1] == 0x49 && data[2] == 0x2a &&
         data[3] == 0x00) ||
        (data[0] == 0x4d && data[1] == 0x4d && data[2] == 0x00 &&
         data[3] == 0x2a);

    if (looks_tiff) {
      // Copy the fuzz payload, then rewrite the header + IFD structure
      // into big-endian (MM\0*) layout so the reader takes the swapped
      // parsing branch. The fuzzer still owns all count/offset bytes;
      // we only flip byte order so the same unchecked count field is
      // reinterpreted big-endian.
      uint8_t *be = reinterpret_cast<uint8_t *>(malloc(size));
      if (be) {
        memcpy(be, data, size);

        // Determine the source byte order of the input.
        bool src_le = (data[0] == 0x49);

        // Force big-endian byte-order mark + magic.
        be[0] = 0x4d;  // 'M'
        be[1] = 0x4d;  // 'M'
        be[2] = 0x00;
        be[3] = 0x2a;  // magic 42

        // Read the first IFD offset in the source's byte order.
        uint32_t ifd_off;
        if (src_le) {
          ifd_off = (uint32_t)data[4] | ((uint32_t)data[5] << 8) |
                    ((uint32_t)data[6] << 16) | ((uint32_t)data[7] << 24);
        } else {
          ifd_off = (uint32_t)data[7] | ((uint32_t)data[6] << 8) |
                    ((uint32_t)data[5] << 16) | ((uint32_t)data[4] << 24);
        }

        // Write it back big-endian.
        be[4] = (uint8_t)((ifd_off >> 24) & 0xff);
        be[5] = (uint8_t)((ifd_off >> 16) & 0xff);
        be[6] = (uint8_t)((ifd_off >> 8) & 0xff);
        be[7] = (uint8_t)(ifd_off & 0xff);

        // Walk the IFD at ifd_off and byte-swap entry fields so the
        // big-endian reader sees the same (untrusted) counts/offsets.
        if (ifd_off + 2 <= size) {
          uint16_t nentries;
          if (src_le) {
            nentries = (uint16_t)be[ifd_off] | ((uint16_t)be[ifd_off + 1] << 8);
          } else {
            nentries =
                (uint16_t)be[ifd_off + 1] | ((uint16_t)be[ifd_off] << 8);
          }
          // Re-emit entry count big-endian.
          be[ifd_off] = (uint8_t)((nentries >> 8) & 0xff);
          be[ifd_off + 1] = (uint8_t)(nentries & 0xff);

          size_t p = (size_t)ifd_off + 2;
          for (uint16_t e = 0; e < nentries; e++) {
            if (p + 12 > size) break;

            // tag (2) : swap
            {
              uint8_t a = be[p], b = be[p + 1];
              be[p] = src_le ? b : a;
              be[p + 1] = src_le ? a : b;
            }
            // type (2) : swap
            {
              uint8_t a = be[p + 2], b = be[p + 3];
              be[p + 2] = src_le ? b : a;
              be[p + 3] = src_le ? a : b;
            }
            // count (4) : swap  <-- the untrusted field we want big-endian
            {
              uint32_t c;
              if (src_le) {
                c = (uint32_t)be[p + 4] | ((uint32_t)be[p + 5] << 8) |
                    ((uint32_t)be[p + 6] << 16) | ((uint32_t)be[p + 7] << 24);
              } else {
                c = (uint32_t)be[p + 7] | ((uint32_t)be[p + 6] << 8) |
                    ((uint32_t)be[p + 5] << 16) | ((uint32_t)be[p + 4] << 24);
              }
              be[p + 4] = (uint8_t)((c >> 24) & 0xff);
              be[p + 5] = (uint8_t)((c >> 16) & 0xff);
              be[p + 6] = (uint8_t)((c >> 8) & 0xff);
              be[p + 7] = (uint8_t)(c & 0xff);
            }
            // value/offset (4) : swap  <-- the untrusted offset
            {
              uint32_t v;
              if (src_le) {
                v = (uint32_t)be[p + 8] | ((uint32_t)be[p + 9] << 8) |
                    ((uint32_t)be[p + 10] << 16) | ((uint32_t)be[p + 11] << 24);
              } else {
                v = (uint32_t)be[p + 11] | ((uint32_t)be[p + 10] << 8) |
                    ((uint32_t)be[p + 9] << 16) | ((uint32_t)be[p + 8] << 24);
              }
              be[p + 8] = (uint8_t)((v >> 24) & 0xff);
              be[p + 9] = (uint8_t)((v >> 16) & 0xff);
              be[p + 10] = (uint8_t)((v >> 8) & 0xff);
              be[p + 11] = (uint8_t)(v & 0xff);
            }

            p += 12;
          }
        }

        run_pipeline(be, size);
        free(be);
      }
    }
  }

  return 0;
}