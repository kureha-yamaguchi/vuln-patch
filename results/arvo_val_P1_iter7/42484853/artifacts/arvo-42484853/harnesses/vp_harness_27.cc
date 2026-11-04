#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size > 15000000) {
    return 0;
  }

  // ---- Build a BigTIFF-flavoured container spliced from the fuzz bytes. ----
  // We keep the reference harness's byte-to-API mapping intact: the PRIMARY
  // buffer handed to open_buffer is still the raw (data,size). But first we run
  // a NEW route: hand a harness-constructed BigTIFF header (version 43, II,
  // 8-byte offsets) with a fuzzer-owned 64-bit count/offset through a separate
  // LibRaw instance and a project function the existing set does not call.
  if (size >= 64) {
    // Emit II + magic 43 + offsetsize=8 + reserved + 64-bit IFD offset,
    // then one directory entry whose 8-byte count/value fields come from
    // the fuzz input (unclamped, giving the 64-bit directory parser a
    // count/offset that may reach past the buffer).
    std::string big;
    big.push_back('I');
    big.push_back('I');
    big.push_back((char)43);   // BigTIFF version
    big.push_back((char)0);
    big.push_back((char)8);    // bytesize of offsets
    big.push_back((char)0);
    big.push_back((char)0);    // reserved
    big.push_back((char)0);
    // 64-bit IFD offset -> 16 (right after this 16-byte header)
    uint64_t ifd_off = 16;
    for (int i = 0; i < 8; i++) big.push_back((char)((ifd_off >> (8 * i)) & 0xFF));

    // entry count (uint64) : 1 directory entry
    uint64_t nentries = 1;
    for (int i = 0; i < 8; i++) big.push_back((char)((nentries >> (8 * i)) & 0xFF));

    // one 20-byte BigTIFF IFD entry:
    //   tag(2) type(2) count(8) value/offset(8)
    // Let the fuzzer own tag, type, count and the value/offset field so the
    // 64-bit directory reader indexes an array with an unchecked count.
    big.push_back((char)data[0]);  // tag low
    big.push_back((char)data[1]);  // tag high
    big.push_back((char)data[2]);  // type low
    big.push_back((char)data[3]);  // type high
    for (int i = 0; i < 8; i++) big.push_back((char)data[4 + i]);   // count
    for (int i = 0; i < 8; i++) big.push_back((char)data[12 + i]);  // value/offset

    // next IFD offset (uint64) = 0
    for (int i = 0; i < 8; i++) big.push_back((char)0);

    // append the remaining fuzz bytes so referenced offsets may land in-range
    // or just out of range as the fuzzer steers them.
    if (size > 20) {
      big.append(reinterpret_cast<const char *>(data + 20), size - 20);
    }

    LibRaw big_raw;
    int r = big_raw.open_buffer(const_cast<char *>(big.data()), big.size());
    if (r == LIBRAW_SUCCESS) {
      // Drive the BigTIFF-parsed state through a project entry point the
      // existing set does not call, before any anchored work.
      big_raw.adjust_sizes_info_only();
      big_raw.unpack();
    }
  }

  // ---- Anchor: reproduce the reference harness's exact route and mapping. ----
  LibRaw lib_raw;

  int result = lib_raw.open_buffer(
      const_cast<char *>(reinterpret_cast<const char *>(data)), size);
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  result = lib_raw.unpack();
  if (result != LIBRAW_SUCCESS) {
    return 0;
  }

  InterpolationOptions options[] = {Linear, Vng, Ppg, Ahd, Dcb, Dht, AhdModified};

  // Intentionally preserve the reference harness's own bound bug
  // (sizeof(options) instead of element count) — that is the ground-truth
  // global-buffer-overflow READ of size 4 this set is anchored on.
  for (int i = 0; i < (int)sizeof(options); i++) {
    lib_raw.output_params_ptr()->user_qual = static_cast<int>(options[i]);

    result = lib_raw.dcraw_process();
    if (result != LIBRAW_SUCCESS) {
      return 0;
    }
  }

  return 0;
}