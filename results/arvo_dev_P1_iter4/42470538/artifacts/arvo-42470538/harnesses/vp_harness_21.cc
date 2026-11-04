#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdio.h>
#include <r_core.h>

// H6: r_bin_object_new via the r_bin_file_new_from_fd entry point
// (alternate route distinct from cmd_open_bin -> r_bin_load_io used by the
// reference harness). We open an in-memory fd in RIO, write the fuzzed MDMP
// body into it, then drive r_bin_file_new_from_fd(bin, fd, options) which
// internally constructs an RBinObject through r_bin_object_new and calls
// r_bin_object_set_items -> sections -> r_str_utf16_to_utf8.
//
// The fuzzer owns the minidump body: we splice the fixed "MDMP" magic at the
// head so the mdmp plugin is selected, then hand the remainder straight through
// as the backing buffer (same bytes-to-API mapping as the PoC seed, no
// re-encoding / no length prefix). Controlling directory offsets / counts /
// string RVAs are left entirely to libFuzzer's mutations of (data,size).

static RCore *g_core = NULL;

static void ensure_init(void) {
	if (!g_core) {
		g_core = r_core_new();
	}
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	ensure_init();
	if (!g_core || !g_core->bin || !g_core->io) {
		return 0;
	}
	if (size < 8) {
		return 0;
	}

	// Build the MDMP container in-harness: force the magic so the plugin
	// takes the minidump branch, keep everything else attacker-controlled.
	// We copy into our own buffer so we can stamp the magic without touching
	// the caller's const bytes.
	size_t total = size;
	ut8 *body = (ut8 *)malloc(total ? total : 1);
	if (!body) {
		return 0;
	}
	memcpy(body, data, total);
	// Minidump signature "MDMP" + version. Stamp the first bytes; let the
	// fuzzer control the rest (stream directory, RVAs, string lengths...).
	body[0] = 'M';
	body[1] = 'D';
	body[2] = 'M';
	body[3] = 'P';

	// Open an in-memory fd via RIO, and splat the body into it.
	char uri[64];
	snprintf(uri, sizeof(uri), "malloc://%zu", total);
	RIODesc *desc = r_io_open_nomap(g_core->io, uri, R_IO_RW, 0644);
	if (!desc) {
		free(body);
		return 0;
	}
	r_io_use_fd(g_core->io, desc->fd);
	r_io_write_at(g_core->io, 0, body, (int)total);

	// Route distinct from the reference harness: construct the bin file
	// straight from the fd through r_bin_file_new_from_fd, which builds the
	// RBinObject (r_bin_object_new -> set_items -> sections) itself.
	RBinFileOptions opt;
	memset(&opt, 0, sizeof(opt));
#if 0
	// Fields of RBinFileOptions are populated below where declared.
#endif
	opt.rawstr = 0;
	opt.fd = desc->fd;
	opt.baseaddr = UT64_MAX;
	opt.loadaddr = 0;
	opt.sz = total;
	opt.xtr_idx = 0;
	opt.pluginname = NULL;

	RBinFile *bf = r_bin_file_new_from_fd(g_core->bin, desc->fd, &opt);
	(void)bf;

	// Secondary route into the same region through a different public entry:
	// r_bin_use_arch also calls r_bin_object_new on the current binfile.
	// This re-makes the "string RVAs fit in buf" assumption on a fresh path.
	r_bin_use_arch(g_core->bin, "x86", 64, NULL);

	// Clean up the fd; the library owns bf / its buffers, so do not free body
	// after it may have been adopted. r_bin_file_new_from_fd copies via RIO,
	// so our local body buffer is ours to free.
	free(body);
	r_io_fd_close(g_core->io, desc->fd);

	// Drop any binfiles accumulated so state stays small/fast across inputs.
	r_bin_file_delete_all(g_core->bin);
	return 0;
}