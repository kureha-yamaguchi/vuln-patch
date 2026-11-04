#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <r_core.h>

// H5: r_bin_dex_new_buf — DEX header parsing with file-controlled size/offset
// fields feeding later r_buf_read lengths. Same root-cause class as the PE
// certificate crash: a file-derived size/offset field is trusted and used to
// drive a read length without a lower-bound/overflow guard.
//
// Route-in: build a DEX container in the harness, splice fuzz bytes into the
// header size/offset fields, then open it via r_core (o malloc:// + oba) so
// load_buffer -> r_bin_dex_new_buf parses it. We never clamp the carved fields.
//
// We also keep the reference harness's exact byte-to-API mapping for the main
// input so the recorded PoC still reaches the anchored PE path and crashes the
// vulnerable build.

static void init_once() {
	static bool done = false;
	if (!done) {
		done = true;
	}
}

// Minimal DEX header is 112 bytes. We build it and let the fuzzer own the
// strings_size / strings_offset / data_size / data_offset fields.
static void run_dex_variant(const uint8_t *data, size_t size) {
	// Need enough bytes to populate the controlling fields.
	if (size < 16) {
		return;
	}
	unsigned char hdr[112];
	memset(hdr, 0, sizeof(hdr));

	// magic: "dex\n035\0"
	hdr[0] = 'd'; hdr[1] = 'e'; hdr[2] = 'x'; hdr[3] = '\n';
	hdr[4] = '0'; hdr[5] = '3'; hdr[6] = '5'; hdr[7] = '\0';

	// checksum (8..11), signature (12..31), then le32 fields begin at 32:
	//   size            @32
	//   header_size     @36
	//   endian          @40
	//   linksection_size@44
	//   linksection_off @48
	//   map_offset      @52
	//   strings_size    @56
	//   strings_offset  @60
	//   types_size      @64
	//   types_offset    @68
	//   ...
	//   data_size       @104
	//   data_offset     @108

	auto put32 = [&](int off, uint32_t v) {
		hdr[off + 0] = (unsigned char)(v & 0xff);
		hdr[off + 1] = (unsigned char)((v >> 8) & 0xff);
		hdr[off + 2] = (unsigned char)((v >> 16) & 0xff);
		hdr[off + 3] = (unsigned char)((v >> 24) & 0xff);
	};
	auto get32 = [&](size_t o) -> uint32_t {
		return (uint32_t)data[o] |
		       ((uint32_t)data[o + 1] << 8) |
		       ((uint32_t)data[o + 2] << 16) |
		       ((uint32_t)data[o + 3] << 24);
	};

	// Carve the controlling fields directly from the fuzz bytes; give the
	// fuzzer the full range (no clamping).
	uint32_t strings_size   = get32(0);
	uint32_t strings_offset = get32(4);
	uint32_t data_size      = get32(8);
	uint32_t data_offset    = get32(12);

	put32(32, (uint32_t)(size + sizeof(hdr))); // size field
	put32(36, 112);                            // header_size
	put32(40, 0x12345678);                     // endian
	put32(56, strings_size);
	put32(60, strings_offset);
	put32(104, data_size);
	put32(108, data_offset);

	// Full DEX buffer = header + fuzz payload (so offsets may point inside it).
	size_t total = sizeof(hdr) + size;
	unsigned char *buf = (unsigned char *)malloc(total);
	if (!buf) {
		return;
	}
	memcpy(buf, hdr, sizeof(hdr));
	memcpy(buf + sizeof(hdr), data, size);

	RCore *r = r_core_new();
	if (!r) {
		free(buf);
		return;
	}
	r_core_cmdf(r, "o malloc://%d", (int)total);
	r_io_write_at(r->io, 0, buf, total);

	// Force the DEX plugin and drive header parsing.
	r_core_cmd0(r, "oba 0");
	// Light exploration of the parsed state.
	r_core_cmd0(r, "i");

	r_core_free(r);
	free(buf);
}

// Anchor: feed the PoC bytes to the API exactly as the reference harness does,
// so the recorded PoC still reaches the PE certificate path.
static void run_anchor(const uint8_t *data, size_t size) {
	RCore *r = r_core_new();
	if (!r) {
		return;
	}
	r_core_cmdf(r, "o malloc://%d", (int)size);
	r_io_write_at(r->io, 0, data, size);

	r_core_cmd0(r, "oba 0");
	r_core_cmd0(r, "ia");

	r_core_free(r);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	init_once();
	if (!data || size == 0) {
		return 0;
	}

	// Explore the DEX sibling route FIRST, so on a FIXED build (where the PE
	// crash is gone) the new route is still reached and mutated.
	run_dex_variant(data, size);

	// Then the anchor: keep the reference harness's exact byte-to-API mapping
	// so the recorded PoC still crashes the vulnerable build.
	run_anchor(data, size);

	return 0;
}