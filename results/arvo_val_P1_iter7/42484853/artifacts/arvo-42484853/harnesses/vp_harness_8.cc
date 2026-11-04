/*  Big-endian TIFF/IFD parser sibling-bug harness (H2).

Keep the reference harness's exact byte-to-API mapping: pass (data, size)
unmodified to open_buffer, then unpack(), then dcraw_process() across the
interpolation modes. The recorded PoC is a little-endian TIFF ("II*\0");
this harness additionally explores the big-endian ("MM\0*") parsing branch
by building a sibling buffer whose header bytes are flipped to MM order,
splicing the fuzzer-owned bytes into the IFD count/offset fields so the
big-endian directory reader sees attacker-controlled counts.
*/

#include <stddef.h>
#include <stdint.h>

#include <string>
#include <vector>

#include <libraw.h>

// Run the exact reference flow: unmodified (data,size) -> open_buffer ->
// unpack -> dcraw_process over all interpolation modes. This preserves the
// PoC's byte-to-API mapping so the seeded PoC still triggers.
static void run_reference_flow(const uint8_t *buf, size_t len) {
  if (len == 0 || len > 15000000) {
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

  static const int options[] = {0, 1, 2, 3, 4, 11, 12};
  for (size_t i = 0; i < sizeof(options) / sizeof(options[0]); i++) {
    lib_raw.output_params_ptr()->user_qual = options[i];
    result = lib_raw.dcraw_process();
    if (result != LIBRAW_SUCCESS) {
      return;
    }
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0 || size > 15000000) {
    return 0;
  }

  // ---- Anchor: feed the PoC bytes exactly as the reference harness does ----
  // This is what makes the seeded PoC crash the vulnerable build.
  run_reference_flow(data, size);

  // ---- Explore H2: big-endian ("MM\0*") IFD parsing branch ----------------
  // Build a sibling buffer that is a byte-for-byte copy of the input but with
  // the TIFF header rewritten to big-endian form, so the MM\0* parsing path
  // reads the (now byte-swapped) count/offset fields with the same unchecked
  // trust-the-count assumption. Only the fixed header magic is synthesised;
  // every count/offset field remains fuzzer-controlled (just re-ordered).
  if (size >= 8) {
    std::vector<uint8_t> be(data, data + size);

    // Force big-endian byte order mark + classic TIFF magic 42.
    be[0] = 'M';
    be[1] = 'M';
    be[2] = 0x00;
    be[3] = 0x2A;

    // The original PoC's first IFD offset lives at bytes [4..7] in
    // little-endian order. Byte-swap it into big-endian so the MM parser
    // lands on the real directory instead of a wild offset.
    uint8_t o0 = data[4], o1 = data[5], o2 = data[6], o3 = data[7];
    be[4] = o3;
    be[5] = o2;
    be[6] = o1;
    be[7] = o0;

    run_reference_flow(be.data(), be.size());
  }

  // ---- Explore: a fully fuzzer-shaped big-endian TIFF container -----------
  // Emit a minimal MM\0* header + one IFD entry whose type / value-count /
  // value-offset fields are carved directly from the fuzz bytes (big-endian),
  // then append the remaining fuzz bytes as the referenced data region. This
  // lets libRaw's big-endian directory reader index an array using a count it
  // read from the file without the LE-path bound check covering it.
  if (size >= 12) {
    std::vector<uint8_t> t;
    t.reserve(size + 32);

    // Big-endian TIFF header.
    t.push_back('M');
    t.push_back('M');
    t.push_back(0x00);
    t.push_back(0x2A);
    // IFD offset = 8 (immediately after header), big-endian.
    t.push_back(0x00);
    t.push_back(0x00);
    t.push_back(0x00);
    t.push_back(0x08);

    // Number of directory entries: take low byte from fuzzer, cap small.
    uint16_t nentries = (uint16_t)((data[0] & 0x07) + 1);
    t.push_back((uint8_t)(nentries >> 8));
    t.push_back((uint8_t)(nentries & 0xFF));

    size_t p = 1;
    for (uint16_t e = 0; e < nentries; e++) {
      // tag (2 bytes BE)
      uint16_t tag = (uint16_t)((p + 1 < size)
                                    ? ((data[p] << 8) | data[p + 1])
                                    : 0x0111 /* StripOffsets */);
      p += 2;
      // type (2 bytes BE) -- fuzzer owned
      uint16_t type = (uint16_t)((p + 1 < size)
                                     ? ((data[p] << 8) | data[p + 1])
                                     : 0x0004 /* LONG */);
      p += 2;
      // count (4 bytes BE) -- fuzzer owned, unclamped
      uint32_t count =
          (uint32_t)((p + 3 < size)
                         ? ((uint32_t)data[p] << 24 |
                            (uint32_t)data[p + 1] << 16 |
                            (uint32_t)data[p + 2] << 8 | (uint32_t)data[p + 3])
                         : 0xFFFFFFFFu);
      p += 4;
      // value/offset (4 bytes BE) -- fuzzer owned, unclamped
      uint32_t valoff =
          (uint32_t)((p + 3 < size)
                         ? ((uint32_t)data[p] << 24 |
                            (uint32_t)data[p + 1] << 16 |
                            (uint32_t)data[p + 2] << 8 | (uint32_t)data[p + 3])
                         : 0x00000020u);
      p += 4;

      t.push_back((uint8_t)(tag >> 8));
      t.push_back((uint8_t)(tag & 0xFF));
      t.push_back((uint8_t)(type >> 8));
      t.push_back((uint8_t)(type & 0xFF));
      t.push_back((uint8_t)(count >> 24));
      t.push_back((uint8_t)(count >> 16));
      t.push_back((uint8_t)(count >> 8));
      t.push_back((uint8_t)(count & 0xFF));
      t.push_back((uint8_t)(valoff >> 24));
      t.push_back((uint8_t)(valoff >> 16));
      t.push_back((uint8_t)(valoff >> 8));
      t.push_back((uint8_t)(valoff & 0xFF));
    }

    // Next IFD offset = 0 (end of chain), big-endian.
    t.push_back(0x00);
    t.push_back(0x00);
    t.push_back(0x00);
    t.push_back(0x00);

    // Append the remaining fuzz bytes as the referenced data blob so that
    // count/offset fields pointing into this region read fuzzer bytes, and
    // counts pointing past it exercise the missing bound check.
    if (p < size) {
      t.insert(t.end(), data + p, data + size);
    }

    run_reference_flow(t.data(), t.size());
  }

  return 0;
}