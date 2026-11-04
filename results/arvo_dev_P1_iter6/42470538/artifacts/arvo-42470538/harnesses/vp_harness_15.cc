#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <r_core.h>

// H1 — reach mdmp sections() -> r_str_utf16_to_utf8 via a NEW route:
//   r_bin_reload() on an already-open fd (not via the 'oba'/'ia' command path
//   that the reference harness uses). r_bin_reload -> r_bin_load_io ->
//   r_bin_load_io2 -> r_bin_file_new_from_bytes -> r_bin_object_new ->
//   r_bin_object_set_items -> cp->sections (mdmp) -> r_str_utf16_to_utf8.
//
// We build a minimal MDMP container in the harness so the mdmp plugin takes
// the branch, and splice fuzz bytes into the stream directory entries whose
// RVA/size/offset fields drive the UTF-16 string pointer/length that
// sections() hands to r_str_utf16_to_utf8 without bounds-checking against the
// copied buffer.

// Minidump layout constants (little-endian on disk).
// MINIDUMP_HEADER:
//   ut32 Signature ("MDMP" = 0x504d444d)
//   ut32 Version
//   ut32 NumberOfStreams
//   ut32 StreamDirectoryRva
//   ut32 CheckSum
//   ut32 TimeDateStamp
//   ut64 Flags
// MINIDUMP_DIRECTORY (per stream):
//   ut32 StreamType
//   ut32 DataSize   (Location.DataSize)
//   ut32 Rva        (Location.Rva)

static void w32(uint8_t *p, uint32_t v) {
	p[0] = (uint8_t)(v & 0xff);
	p[1] = (uint8_t)((v >> 8) & 0xff);
	p[2] = (uint8_t)((v >> 16) & 0xff);
	p[3] = (uint8_t)((v >> 24) & 0xff);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	// Need a handful of bytes to control the stream directory fields.
	if (size < 16) {
		return 0;
	}

	// Carve controlling fields from the fuzz input. Give libFuzzer the whole
	// range of each (no clamping to "safe" values) so it can push RVA/size
	// past the end of the copied buffer.
	uint32_t ctl_type = ((uint32_t)data[0]) | ((uint32_t)data[1] << 8) |
	                    ((uint32_t)data[2] << 8) | ((uint32_t)data[3] << 8);
	uint32_t ctl_size = ((uint32_t)data[4]) | ((uint32_t)data[5] << 8) |
	                    ((uint32_t)data[6] << 16) | ((uint32_t)data[7] << 24);
	uint32_t ctl_rva  = ((uint32_t)data[8]) | ((uint32_t)data[9] << 8) |
	                    ((uint32_t)data[10] << 16) | ((uint32_t)data[11] << 24);

	// Header 32 bytes, directory: we emit a small number of stream entries.
	const uint32_t MDMP_SIGNATURE = 0x504d444d; // 'MDMP'
	const uint32_t hdr_sz = 32;
	const uint32_t dir_entry_sz = 12;

	// Up to 3 directory entries: one fully fuzz-controlled (type/size/rva from
	// carved fields), one MODULE_LIST-like, one MISC-like. Keep nstreams small.
	const uint32_t nstreams = 3;
	const uint32_t dir_rva = hdr_sz;
	const uint32_t dir_sz = nstreams * dir_entry_sz;

	// Payload: the remaining fuzz bytes become the stream data region. The
	// mdmp plugin reads stream records at RVAs it trusts; pointing an RVA/size
	// into or past this region drives the UTF-16 walk.
	const uint8_t *payload = data + 12;
	size_t payload_len = size - 12;

	size_t total = hdr_sz + dir_sz + payload_len;
	if (total < hdr_sz + dir_sz) {
		return 0;
	}

	uint8_t *buf = (uint8_t *)malloc(total);
	if (!buf) {
		return 0;
	}
	memset(buf, 0, hdr_sz + dir_sz);

	// MINIDUMP_HEADER
	w32(buf + 0, MDMP_SIGNATURE);
	w32(buf + 4, 0x0000a793);      // Version (mirrors PoC-ish version word)
	w32(buf + 8, nstreams);        // NumberOfStreams
	w32(buf + 12, dir_rva);        // StreamDirectoryRva
	w32(buf + 16, 0);              // CheckSum
	w32(buf + 20, 0);              // TimeDateStamp
	w32(buf + 24, 0);              // Flags low
	w32(buf + 28, 0);              // Flags high

	// Directory entries.
	uint8_t *d = buf + dir_rva;

	// Entry 0: fully fuzz-controlled type/size/rva — this is the knob we hand
	// to the plugin's stream parser so it can carry an out-of-range string.
	w32(d + 0, ctl_type);
	w32(d + 4, ctl_size);
	w32(d + 8, ctl_rva);

	// Entry 1: ModuleListStream (type 4), pointing at the payload region with a
	// fuzz-derived size so the module name RVA machinery is reachable.
	w32(d + 12, 4);
	w32(d + 16, ctl_size);
	w32(d + 20, hdr_sz + dir_sz); // rva = start of payload

	// Entry 2: MiscInfoStream (type 15) with the carved RVA/size, another path
	// into string handling.
	w32(d + 24, 15);
	w32(d + 28, ctl_size);
	w32(d + 32, ctl_rva);

	// Copy the fuzz payload after the directory.
	if (payload_len) {
		memcpy(buf + hdr_sz + dir_sz, payload, payload_len);
	}

	RCore *core = r_core_new();
	if (!core) {
		free(buf);
		return 0;
	}

	// Open an in-memory file sized to our container, write the container, then
	// drive the NEW route: r_bin_reload() on the current fd. This exercises
	// r_bin_load_io -> ... -> r_bin_object_set_items -> cp->sections for mdmp
	// without going through the 'oba'/'ia' command path used by the reference
	// harness.
	r_core_cmdf(core, "o malloc://%zu", total);
	r_io_write_at(core->io, 0, buf, total);

	int fd = r_io_fd_get_current(core->io);
	if (fd >= 0) {
		// Primary new route: r_bin_reload parses the fd through the bin layer.
		r_bin_reload(core->bin, fd, 0);

		// Sibling public entry: r_bin_load_as forces a second parse pass,
		// another distinct caller of r_bin_load_io into the same region.
		r_bin_load_as(core->bin, NULL, 0, 0, 0, fd, core->bin->rawstr, 0, NULL);
	}

	r_core_free(core);
	free(buf);
	return 0;
}