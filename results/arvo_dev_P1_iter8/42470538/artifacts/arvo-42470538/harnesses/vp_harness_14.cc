#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdio.h>
#include <r_core.h>

// H1: drive the mdmp sections() path, but reach it through a DIFFERENT public
// route than the reference harness.  The reference harness uses
//   "o malloc://..."; "oba 0"
// which funnels through cmd_open -> cmd_open_bin -> r_bin_load_io.
// Here we open a real file-descriptor-backed IO via r_io_open_nomap and then
// call the public r_bin_load_io / r_bin_reload entry points DIRECTLY, bypassing
// the command dispatcher.  That opens the r_io_open_nomap / r_io_use_fd /
// r_bin_load_io route (not exercised by the accepted set) into the same
// mdmp sections() -> r_str_utf16_to_utf8 region.
//
// The fuzzer owns the minidump header, the stream directory, and the module
// name RVA/length fields that control len_src passed into r_str_utf16_to_utf8,
// so mutations of the seed PoC steer the controlling offsets/lengths.

static RCore *g_core = NULL;

static void ensure_init() {
	if (!g_core) {
		g_core = r_core_new();
	}
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 4 || size > (1 << 20)) {
		return 0;
	}
	ensure_init();
	if (!g_core) {
		return 0;
	}
	RCore *core = g_core;

	// Build the container IN THE HARNESS: force the MDMP magic so the mdmp
	// plugin is selected, but keep the rest of the bytes under fuzzer control
	// (stream directory, module list, name RVA/length).  We splice the fixed
	// 'MDMP' magic over the first 4 bytes of the payload so even a mutated
	// seed keeps steering the right dialect.
	size_t bufsz = size;
	ut8 *buf = (ut8 *) malloc(bufsz ? bufsz : 1);
	if (!buf) {
		return 0;
	}
	memcpy(buf, data, size);
	// Fixed magic to keep the mdmp branch taken.
	buf[0] = 'M';
	buf[1] = 'D';
	buf[2] = 'M';
	buf[3] = 'P';

	// Carve a controlling offset/length from the tail of the input and splice
	// it over plausible stream-directory fields, if the buffer is large enough.
	// This lets libFuzzer drive the name RVA/length that becomes len_src.
	if (bufsz >= 32) {
		// Minidump header: magic(4) version(4) NumberOfStreams(4) StreamDirRva(4)
		// Leave version/count/rva fuzzer-controlled but nudge a couple of bytes
		// from the explicit "controlling field" region so the fuzzer sees a
		// direct knob on offsets that run past end-of-buffer.
		ut32 ctl = (ut32) (bufsz - 4);
		// write a large length-ish value derived from input into a dir slot
		ut32 pick = (data[size - 1] |
		             ((ut32) data[size - 2] << 8) |
		             ((ut32) data[size - 3] << 16) |
		             ((ut32) data[size - 4] << 24));
		// place it where mdmp stream descriptors expect a size/rva, past header
		memcpy(buf + 8, &pick, sizeof(pick));   // NumberOfStreams / count
		memcpy(buf + 12, &ctl, sizeof(ctl));    // StreamDirectoryRva-ish
	}

	// Open an in-memory, fd-backed IO WITHOUT mapping (new route:
	// r_io_open_nomap instead of the "o malloc://" command path).
	char uri[64];
	snprintf(uri, sizeof(uri), "malloc://%u", (unsigned) bufsz);

	RIODesc *desc = NULL;
	int fd = -1;
	try {
		desc = r_io_open_nomap(core->io, uri, R_IO_READ | R_IO_WRITE, 0644);
	} catch (...) {
		free(buf);
		return 0;
	}
	if (!desc) {
		free(buf);
		return 0;
	}
	fd = desc->fd;

	try {
		r_io_use_fd(core->io, fd);
		r_io_write_at(core->io, 0, buf, bufsz);
	} catch (...) {
		free(buf);
		return 0;
	}

	// Drive the bin loader DIRECTLY through the public API (r_bin_load_io),
	// rather than through cmd_open/cmd_open_bin.  This reaches
	// r_bin_load_io -> r_bin_load_io2 -> r_bin_file_new_from_bytes
	// -> r_bin_object_new -> r_bin_object_set_items -> sections
	// -> r_str_utf16_to_utf8 along a route the accepted set did not take.
	try {
		r_bin_load_io(core->bin, fd, 0, 0, 0, 0, NULL);
	} catch (...) {
		free(buf);
		return 0;
	}

	// Re-entrant / sibling entry: force a reload of the same descriptor so the
	// mdmp parser walks the attacker-controlled offsets a second time via a
	// different public entry point (r_bin_reload).
	try {
		r_bin_reload(core->bin, fd, 0);
	} catch (...) {
		free(buf);
		return 0;
	}

	// Clean up the per-input IO descriptor without touching anything the bin
	// subsystem may still own.  (Do not free the core; it is reused.)
	try {
		r_core_cmd0(core, "o-*");
	} catch (...) {
	}

	free(buf);
	return 0;
}