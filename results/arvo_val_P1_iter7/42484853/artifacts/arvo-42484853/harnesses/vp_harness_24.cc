#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include <libraw.h>

// Run the full reference pipeline on a given buffer.
// This preserves the exact byte-to-API mapping of the original target so the
// recorded PoC still triggers the known crash when fed unchanged.
static void drive(const uint8_t *buf, size_t len) {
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

  int options[] = {0, 1, 2, 3, 4, 11, 12};
  for (size_t i = 0; i < sizeof(options) / sizeof(options[0]); i++) {
    lib_raw.output_params_ptr()->user_qual = options[i];
    result = lib_raw.dcraw_process();
    if (result != LIBRAW_SUCCESS) {
      return;
    }
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // ---------------------------------------------------------------------------
  // ANCHOR: feed the raw bytes to open_buffer EXACTLY as the reference harness
  // does. The recorded PoC (a classic little-endian TIFF, II*\0) reaches the
  // known global-buffer-overflow through this call with no re-encoding, no
  // prefix consumption, and no extra early checks.
  // ---------------------------------------------------------------------------
  drive(data, size);

  // ---------------------------------------------------------------------------
  // EXPLORE (H3): BigTIFF directory reader (version 43 branch).
  //
  // Build a BigTIFF container in-harness so the library takes the 64-bit
  // directory parser instead of the classic parser. We splice the fuzz bytes
  // into the file-controlled count/offset fields that the BigTIFF IFD reader
  // trusts without bounding against the buffer. The fuzzer owns the 64-bit
  // count and value/offset fields (they are NOT clamped to safe values), so
  // mutations of the PoC can drive the BigTIFF array reader past the mapped
  // buffer in the same way the classic path does.
  //
  // This runs as a SECOND, independent open_buffer call on a distinct buffer,
  // so it never disturbs the anchor above. On the fixed build (where the known
  // crash is gone) the whole harness runs and the fuzzer explores this route.
  // ---------------------------------------------------------------------------
  if (size >= 32) {
    // BigTIFF header is 16 bytes:
    //   [0..1]  byte order     : "II" (little-endian)
    //   [2..3]  version        : 43 (0x002B)  -> BigTIFF
    //   [4..5]  offset size    : 8
    //   [6..7]  reserved       : 0
    //   [8..15] first IFD off  : 64-bit offset to the directory
    //
    // BigTIFF IFD:
    //   [0..7]   entry count   : 64-bit
    //   per entry (20 bytes):
    //     [0..1]  tag
    //     [2..3]  type
    //     [4..11] count        : 64-bit (file-controlled, unbounded)
    //     [12..19] value/offset: 64-bit (file-controlled, unbounded)
    //   trailing [..7] next IFD : 64-bit

    const size_t ifd_off = 16;
    // 1 entry -> 8 (count) + 20 (entry) + 8 (next) = 36 bytes of directory.
    std::string tiff;
    tiff.reserve(size + 64);

    // --- header ---
    tiff.push_back('I');
    tiff.push_back('I');
    tiff.push_back((char)43);   // version 43
    tiff.push_back((char)0);
    tiff.push_back((char)8);    // offset size = 8
    tiff.push_back((char)0);
    tiff.push_back((char)0);    // reserved
    tiff.push_back((char)0);
    // first IFD offset = 16 (little-endian 64-bit)
    uint64_t off = ifd_off;
    for (int i = 0; i < 8; i++) tiff.push_back((char)((off >> (8 * i)) & 0xFF));

    // --- IFD entry count: carve from fuzz bytes (unbounded) ---
    // Use a modest entry count derived from input so the parser loops; but the
    // dangerous field is the per-tag count below. We emit exactly 1 entry.
    uint64_t entry_count = 1;
    for (int i = 0; i < 8; i++)
      tiff.push_back((char)((entry_count >> (8 * i)) & 0xFF));

    // --- single entry ---
    // tag: use StripOffsets-ish tag carved from fuzz bytes so the array reader
    // path can be reached.
    uint16_t tag = (uint16_t)(data[0] | (data[1] << 8));
    tiff.push_back((char)(tag & 0xFF));
    tiff.push_back((char)((tag >> 8) & 0xFF));

    // type: carve from fuzz bytes (e.g. 3=SHORT,4=LONG,16=LONG8 for BigTIFF)
    uint16_t type = (uint16_t)(data[2] | (data[3] << 8));
    tiff.push_back((char)(type & 0xFF));
    tiff.push_back((char)((type >> 8) & 0xFF));

    // count: 64-bit, fully fuzzer-controlled, NOT clamped.
    uint64_t count = 0;
    for (int i = 0; i < 8 && (size_t)(4 + i) < size; i++)
      count |= ((uint64_t)data[4 + i]) << (8 * i);
    for (int i = 0; i < 8; i++)
      tiff.push_back((char)((count >> (8 * i)) & 0xFF));

    // value/offset: 64-bit, fully fuzzer-controlled, NOT clamped.
    uint64_t voff = 0;
    for (int i = 0; i < 8 && (size_t)(12 + i) < size; i++)
      voff |= ((uint64_t)data[12 + i]) << (8 * i);
    for (int i = 0; i < 8; i++)
      tiff.push_back((char)((voff >> (8 * i)) & 0xFF));

    // --- next IFD offset = 0 ---
    for (int i = 0; i < 8; i++) tiff.push_back((char)0);

    // Append the remaining fuzz bytes as payload the trusted offsets may point
    // at (or past), letting the reader walk off the buffer edge.
    if (size > 20)
      tiff.append(reinterpret_cast<const char *>(data + 20), size - 20);

    drive(reinterpret_cast<const uint8_t *>(tiff.data()), tiff.size());
  }

  return 0;
}