#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <r_core.h>

// H5: DEX binary route into r_bin_dex_new_buf / r_bin_open_io.
//
// Root cause under analysis: a file-controlled size/length field is trusted
// without a lower bound and fed to r_buf_read / r_buf_read_at as a length,
// where an underflow/overflow produces a negative-size-param.
//
// This harness builds a DEX container in-memory and splices fuzz-controlled
// bytes into the header size/offset fields (strings_size/offset, data_size,
// etc.), then drives the DEX parser via r_bin_open_io (reached through
// r_core cmd "oba"). We additionally use r_core_cmd0 "iz"/"ic"/"is" to force
// the parser to walk the string/class/symbol tables, so that trusted header
// counts feed later reads.
//
// Unlike the PoC path (PE "ia"), this enters r_bin_open_io via a DEX plugin,
// a route no accepted harness exercises, and drives r_bin_dex_new_buf's
// header-size trust directly.

static void le32(uint8_t *p, uint32_t v) {
	p[0] = (uint8_t)(v & 0xff);
	p[1] = (uint8_t)((v >> 8) & 0xff);
	p[2] = (uint8_t)((v >> 16) & 0xff);
	p[3] = (uint8_t)((v >> 24) & 0xff);
}

static uint32_t rd32(const uint8_t *p) {
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
	       ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	// We need enough bytes to carve the controlling header fields.
	// The DEX header is 112 bytes; magic(8)+checksum(4)+signature(20) = 32
	// fixed, then 20 ut32 fields follow. We let the fuzzer own the
	// offset/size fields and append a payload tail.
	if (size < 16) {
		return 0;
	}

	// Build a DEX container of at least 112 bytes plus fuzz payload tail.
	size_t tail = size;               // all fuzz bytes become the payload tail
	size_t total = 112 + tail;
	uint8_t *buf = (uint8_t *)malloc(total);
	if (!buf) {
		return 0;
	}
	memset(buf, 0, total);

	// Fixed DEX magic: "dex\n035\0"
	buf[0] = 'd'; buf[1] = 'e'; buf[2] = 'x'; buf[3] = '\n';
	buf[4] = '0'; buf[5] = '3'; buf[6] = '5'; buf[7] = '\0';

	// checksum (offset 8), signature (offset 12..31) — leave as fuzz-derived
	// but harmless; fill from fuzz bytes so mutations vary them.
	for (int i = 8; i < 32 && (size_t)(i - 8) < size; i++) {
		buf[i] = data[i - 8];
	}

	// Header ut32 fields begin at offset 32:
	//  32 size
	//  36 header_size
	//  40 endian
	//  44 linksection_size
	//  48 linksection_offset
	//  52 map_offset
	//  56 strings_size      <-- controlling
	//  60 strings_offset    <-- controlling
	//  64 types_size
	//  68 types_offset
	//  72 prototypes_size
	//  76 prototypes_offset
	//  80 fields_size
	//  84 fields_offset
	//  88 method_size
	//  92 method_offset
	//  96 class_size
	// 100 class_offset
	// 104 data_size         <-- controlling
	// 108 data_offset       <-- controlling

	// Derive the controlling fields directly from the first fuzz bytes so
	// libFuzzer has the whole 32-bit range to hit underflow/overflow paths.
	// No clamping.
	uint32_t strings_size   = rd32(data + 0);
	uint32_t strings_offset = (size >= 8)  ? rd32(data + 4)  : 0;
	uint32_t data_size      = (size >= 12) ? rd32(data + 8)  : 0;
	uint32_t data_offset    = (size >= 16) ? rd32(data + 12) : 0;

	// Reasonable fixed header geometry, but the size/offset fields are raw.
	le32(buf + 32, (uint32_t)total);   // size
	le32(buf + 36, 0x70);              // header_size = 112
	le32(buf + 40, 0x12345678);        // endian tag
	// link section
	le32(buf + 44, 0);
	le32(buf + 48, 0);
	// map offset
	le32(buf + 52, 0);
	// strings (fuzz-controlled)
	le32(buf + 56, strings_size);
	le32(buf + 60, strings_offset);
	// types / prototypes / fields / methods / classes: keep small but
	// let a few also be fuzz-driven via the tail content.
	le32(buf + 64, 0);  le32(buf + 68, 0);
	le32(buf + 72, 0);  le32(buf + 76, 0);
	le32(buf + 80, 0);  le32(buf + 84, 0);
	le32(buf + 88, 0);  le32(buf + 92, 0);
	le32(buf + 96, 0);  le32(buf + 100, 0);
	// data (fuzz-controlled)
	le32(buf + 104, data_size);
	le32(buf + 108, data_offset);

	// Splice the whole fuzz payload into the tail region so that string/data
	// offsets pointing anywhere into the file hit mutated bytes.
	if (tail > 0) {
		memcpy(buf + 112, data, tail);
	}

	static int initialized = 0;
	RCore *core = r_core_new();
	if (!core) {
		free(buf);
		return 0;
	}
	initialized = 1;
	(void)initialized;

	// Open an in-memory file sized to the DEX container and write it.
	r_core_cmdf(core, "o malloc://%zu", total);
	r_io_write_at(core->io, 0, buf, total);

	// Drive r_bin_open_io via the DEX plugin: force plugin selection to dex.
	// "oba 0" loads a bin from fd 0 at offset 0, reaching r_bin_open_io ->
	// r_bin_file_new_from_bytes -> r_bin_object_new -> load_buffer ->
	// r_bin_dex_new_buf, where the trusted header fields feed r_buf_read.
	r_core_cmd0(core, "oba 0");

	// Walk string / symbol / class tables so header-derived counts and
	// offsets actually feed downstream reads.
	r_core_cmd0(core, "iz");
	r_core_cmd0(core, "is");
	r_core_cmd0(core, "ic");

	r_core_free(core);
	free(buf);
	return 0;
}