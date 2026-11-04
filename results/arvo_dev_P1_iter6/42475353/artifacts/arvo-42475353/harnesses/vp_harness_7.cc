#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdio.h>
#include <r_core.h>

// Build a DEX container whose header size/offset fields are carved from the
// fuzz input (no clamping), splice the remaining fuzz bytes as DEX payload,
// then drive it through the public open path so load_buffer ->
// r_bin_dex_new_buf parses the file-controlled header fields and performs
// r_buf_read lengths derived from them (same root cause: a file-controlled
// length/offset trusted into r_buf_read).

static void put_le32(uint8_t *p, uint32_t v) {
	p[0] = (uint8_t)(v & 0xff);
	p[1] = (uint8_t)((v >> 8) & 0xff);
	p[2] = (uint8_t)((v >> 16) & 0xff);
	p[3] = (uint8_t)((v >> 24) & 0xff);
}

static uint32_t get_le32(const uint8_t *p) {
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
	       ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	static RCore *r = NULL;
	if (!r) {
		r = r_core_new();
		if (!r) {
			return 0;
		}
	}

	// We need enough carve bytes to fill the header's variable fields.
	// Header layout (after 8-byte magic): we will fill
	//   checksum(4) signature(20) size(4) header_size(4) endian(4)
	//   linksection_size(4) linksection_offset(4) map_offset(4)
	//   strings_size(4) strings_offset(4) types_size(4) types_offset(4)
	//   prototypes_size(4) prototypes_offset(4) fields_size(4)
	//   fields_offset(4) method_size(4) method_offset(4)
	//   class_size(4) class_offset(4) data_size(4) data_offset(4)
	// = 8 + 4 + 20 + 20*4 = 112 bytes total header.
	//
	// We take the first bytes of the fuzz input directly to fill the
	// header body so the fuzzer owns strings_size / strings_offset /
	// the various size+offset pairs end-to-end. The remainder becomes
	// the DEX payload body, growing the buffer so computed offsets can
	// land inside or outside it.

	const size_t HEADER = 112;
	const size_t MAGIC = 8;
	const size_t BODY = HEADER - MAGIC; // 104 header bytes after magic

	// Need at least enough to populate the header meaningfully.
	if (size < 8) {
		return 0;
	}

	// Total buffer: header (112) + trailing payload taken from the rest
	// of the fuzz input. Keep a sane cap to stay fast.
	size_t payload = size;
	if (payload > 4096) {
		payload = 4096;
	}
	size_t total = HEADER + payload;

	uint8_t *buf = (uint8_t *)calloc (1, total);
	if (!buf) {
		return 0;
	}

	// DEX magic: "dex\n035\0"
	memcpy (buf, "dex\n035", 7);
	buf[7] = 0x00;

	// Fill the 104-byte header body (checksum..data_offset) from the
	// fuzz input, cycling if the input is shorter so every field is
	// still fuzzer-influenced rather than zeroed.
	for (size_t i = 0; i < BODY; i++) {
		buf[MAGIC + i] = data[i % size];
	}

	// The remainder of the fuzz input becomes the trailing payload so
	// the file is big enough for some offsets to point inside it.
	if (payload > 0) {
		memcpy (buf + HEADER, data, payload);
	}

	// Explicitly carve the controlling fields and write them WITHOUT
	// clamping so the fuzzer can drive strings_size/offset,
	// linksection, map, types/prototypes/fields/method/class/data
	// size+offset pairs to any value, including giant / underflow-prone
	// values that feed r_buf_read-derived lengths.
	// Offsets of fields within buf (relative to start):
	//   8  checksum
	//  12  signature[20]
	//  32  size
	//  36  header_size
	//  40  endian
	//  44  linksection_size
	//  48  linksection_offset
	//  52  map_offset
	//  56  strings_size      <-- primary controlled field
	//  60  strings_offset    <-- primary controlled field
	//  64  types_size
	//  68  types_offset
	//  72  prototypes_size
	//  76  prototypes_offset
	//  80  fields_size
	//  84  fields_offset
	//  88  method_size
	//  92  method_offset
	//  96  class_size
	// 100  class_offset
	// 104  data_size
	// 108  data_offset

	// Pull a few seed dwords from the tail of the input to directly
	// stress the strings_size / strings_offset fields, which gate the
	// calloc(strings_size+1) and the per-string r_buf_read loop.
	if (size >= 16) {
		uint32_t s_size = get_le32 (data + 0);
		uint32_t s_off  = get_le32 (data + 4);
		uint32_t t_size = get_le32 (data + 8);
		uint32_t t_off  = get_le32 (data + 12);
		put_le32 (buf + 56, s_size);  // strings_size (unclamped)
		put_le32 (buf + 60, s_off);   // strings_offset (unclamped)
		put_le32 (buf + 64, t_size);  // types_size
		put_le32 (buf + 68, t_off);   // types_offset
	}
	// endian tag: leave fuzzer-controlled too (already filled above).

	// Load it through the public open path. Use a fresh malloc:// each
	// time and write the crafted DEX bytes, then trigger bin open +
	// analysis the same byte-to-API way as the reference harness
	// (o malloc://N ; write ; oba 0 ; ia). This routes through
	// r_bin_open_io -> r_bin_file_new_from_bytes -> r_bin_object_new
	// -> load_buffer -> r_bin_dex_new_buf.
	r_core_cmdf (r, "o malloc://%d", (int)total);
	r_io_write_at (r->io, 0, buf, total);

	r_core_cmd0 (r, "oba 0");
	r_core_cmd0 (r, "ia");

	// Also exercise a sibling bin-command path that re-walks the object
	// (string listing), driving the same parsed DEX state through more
	// of the region before teardown.
	r_core_cmd0 (r, "izz");
	r_core_cmd0 (r, "ic");

	// Close the file we opened so the next input starts clean without
	// leaking descriptors; the core itself is reused.
	r_core_cmd0 (r, "o-*");

	free (buf);
	return 0;
}