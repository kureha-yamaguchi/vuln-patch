#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <r_core.h>

// H3: drive r_bin_object_new's offset/sz arithmetic (bytes_sz - offset underflow,
// malloc(sz)/r_buf_read_at(sz) with attacker-influenced sz) via the public
// r_bin_open entry point with a non-zero opt.offset.

static RCore *g_core = NULL;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 16) {
		return 0;
	}

	// Carve the controlling fields explicitly, giving libFuzzer the whole range.
	// First 8 bytes: load offset (fed to opt.offset -> r_bin_object_new offset).
	// Next 8 bytes: load size   (fed to opt.sz     -> r_bin_object_new sz).
	ut64 carved_offset =
		((ut64)data[0]) | ((ut64)data[1] << 8) | ((ut64)data[2] << 16) |
		((ut64)data[3] << 24) | ((ut64)data[4] << 32) | ((ut64)data[5] << 40) |
		((ut64)data[6] << 48) | ((ut64)data[7] << 56);
	ut64 carved_sz =
		((ut64)data[8]) | ((ut64)data[9] << 8) | ((ut64)data[10] << 16) |
		((ut64)data[11] << 24) | ((ut64)data[12] << 32) | ((ut64)data[13] << 40) |
		((ut64)data[14] << 48) | ((ut64)data[15] << 56);

	// Remainder is the container payload. Keep the reference harness's
	// bytes-to-API mapping: the raw bytes become the malloc:// backing store,
	// so the recorded PoC (MZ header ...) remains a valid seed that drives the
	// PE / any-plugin selection downstream.
	const uint8_t *payload = data + 16;
	size_t payload_sz = size - 16;

	if (!g_core) {
		g_core = r_core_new ();
		if (!g_core) {
			return 0;
		}
	}
	RCore *core = g_core;

	// Create an in-memory backing file and write the payload into it.
	char uri[64];
	snprintf (uri, sizeof (uri), "malloc://%zu", payload_sz ? payload_sz : (size_t)1);
	RIODesc *desc = r_io_open (core->io, uri, R_PERM_RW, 0644);
	if (!desc) {
		return 0;
	}
	if (payload_sz) {
		r_io_desc_write (desc, payload, (int)payload_sz);
	}

	// ROUTE: r_bin_open (uncovered public entry) with a NON-ZERO offset.
	// r_bin_open -> r_bin_open_io -> r_bin_file_new_from_bytes -> r_bin_object_new.
	// The offset/sz we carve flow into r_bin_object_new's
	//   o->obj_size = (bytes_sz >= sz + offset)? sz : 0;
	//   ut64 bsz = bytes_sz - offset;  (underflow when offset > bytes_sz)
	//   ut8 *bytes = malloc(sz); r_buf_read_at(buf, offset, bytes, sz);
	// i.e. the same "trusted length into r_buf_read" root cause as the cert path.
	RBinOptions opt;
	r_bin_options_init (&opt, desc->fd, /*baseaddr*/ carved_offset,
		/*loadaddr*/ carved_offset, core->bin->rawstr);
	// r_bin_options_init may not set offset/sz; set them explicitly and give the
	// fuzzer the full range (no clamping to "safe" values).
	opt.offset = carved_offset;
	opt.sz = carved_sz;
	opt.fd = desc->fd;

	// Public entry point not exercised by prior harnesses as a direct route here.
	r_bin_open (core->bin, uri, &opt);

	// Also exercise r_bin_reload, which re-enters r_bin_open_io with a fresh
	// baseaddr derived from the same untrusted value -> same object_new path.
	r_bin_reload (core->bin, desc->fd, carved_offset);

	// Clean up the file we own; the library owns the bin objects, leave them.
	r_io_desc_close (desc);

	return 0;
}