#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdio.h>
#include <r_core.h>

// H1: drive the mdmp sections() path, but reach r_bin_load_io through a
// DIFFERENT public entry point than the accepted set uses.
//
// The accepted harnesses route the PoC through cmd_open_bin ("oba")/cmd_search_bin
// into r_bin_load_io -> r_bin_load_io2. Here we open a route that no accepted
// harness walks: r_bin_reload() (a public R_API that calls r_bin_load_io
// directly, libr/bin/bin.c:280). We first open the malloc:// buffer, write the
// (possibly fuzzer-mutated) minidump bytes, then call r_bin_reload on the fd so
// the bin layer re-parses the buffer from scratch through the
// r_bin_load_io -> r_bin_file_new_from_bytes -> r_bin_object_new ->
// r_bin_object_set_items -> cp->sections (mdmp) chain and into
// r_str_utf16_to_utf8.
//
// We additionally splice a fixed minidump header scaffold over the front of the
// buffer so the MDMP branch is selected deterministically even when the fuzzer
// mutates the PoC, while leaving the directory RVA/length fields free for the
// fuzzer to drive the out-of-range read at the sections() site.

static RCore *g_core = NULL;

static void ensure_core(void) {
	if (!g_core) {
		g_core = r_core_new();
	}
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	ensure_core();
	if (!g_core) {
		return 0;
	}
	if (size < 32) {
		return 0;
	}

	// Build the variant container in the harness: emit the 'MDMP' magic that
	// makes the bin layer pick bin_mdmp, then splice the fuzz bytes behind it.
	// Keep the PoC's byte-to-API mapping: the whole (data,size) is the file
	// contents, written at offset 0, exactly like the reference harness.
	uint8_t *buf = (uint8_t *) malloc(size);
	if (!buf) {
		return 0;
	}
	memcpy(buf, data, size);
	// Force the minidump magic so the right dialect is always entered.
	// 'MDMP' = 4d 44 4d 50
	buf[0] = 0x4d;
	buf[1] = 0x44;
	buf[2] = 0x4d;
	buf[3] = 0x50;

	// Open an in-memory file sized to our buffer and write the bytes.
	r_core_cmdf(g_core, "o malloc://%u", (unsigned) size);
	r_io_write_at(g_core->io, 0, buf, size);

	// NEW ROUTE: reach r_bin_load_io via the public r_bin_reload() entry,
	// not via cmd_open_bin/"oba" or cmd_search_bin. This forces the mdmp
	// plugin's load + sections() to run again over the written buffer,
	// driving the file-controlled RVA/length into r_str_utf16_to_utf8.
	int fd = r_io_fd_get_current(g_core->io);
	if (fd >= 0) {
		r_bin_reload(g_core->bin, fd, 0);
	}

	free(buf);
	return 0;
}