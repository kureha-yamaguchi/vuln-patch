#include <stdio.h>
#include <r_core.h>

#include <cstdint>
#include <cstddef>
#include <cstdlib>
#include <cstring>

// H6: r_bin_object_set_items via a NEW route.
// Anchor keeps the reference harness bytes-to-API mapping (raw bytes -> malloc:// IO),
// but instead of the generic "oba 0" / "ia" path we drive the mdmp through the
// public r_bin_load_as entry point (not exercised by any accepted harness),
// which flows r_bin_load_as -> r_bin_load_io -> r_bin_load_io2 ->
// r_bin_file_new_from_bytes -> r_bin_object_new -> r_bin_object_set_items,
// where cp->sections / cp->mem are dispatched over fuzz-controlled mdmp fields.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	static RCore *core = NULL;
	if (!core) {
		core = r_core_new();
		if (!core) {
			return 0;
		}
	}
	if (!data || size < 4) {
		return 0;
	}

	// Build an MDMP container in-harness: fixed "MDMP" magic so the mdmp
	// plugin is selected by r_bin_get_binplugin_by_bytes, and splice the
	// fuzz bytes into the stream/offset/length fields the parser trusts.
	// We give libFuzzer the whole range of those fields (no clamping).
	size_t total = size + 32;
	ut8 *buf = (ut8 *) malloc(total);
	if (!buf) {
		return 0;
	}
	// Fixed magic/version header that makes the library take the mdmp branch.
	buf[0] = 'M';
	buf[1] = 'D';
	buf[2] = 'M';
	buf[3] = 'P';
	// Copy the fuzz payload right after the magic so mutations drive the
	// minidump header fields (StreamCount, StreamDirectoryRva, module/name
	// offsets and lengths) that control src/len_src for r_str_utf16_to_utf8.
	memcpy(buf + 4, data, size);
	// Tail padding; left for the fuzzer to overwrite via growth.
	memset(buf + 4 + size, 0, total - (4 + size));

	int fd = -1;

	// Place the container bytes into an in-memory IO fd (same bytes->API
	// mapping as the reference harness, via malloc://).
	{
		char uri[64];
		snprintf(uri, sizeof(uri), "malloc://%zu", total);
		RIODesc *desc = NULL;
		int rc = 0;
		// r_io_open_nomap is a public IO entry; guard with try in case the
		// library throws (it generally does not, but matches project style).
		(void) rc;
		// Use the core's io binding so the bin iob is wired up.
		desc = r_io_open_nomap(core->io, uri, R_IO_READ | R_IO_WRITE, 0644);
		if (!desc) {
			free(buf);
			return 0;
		}
		fd = desc->fd;
		r_io_use_fd(core->io, fd);
		r_io_write_at(core->io, 0, buf, total);
	}

	// NEW ROUTE: r_bin_load_as — a public entry point not used by any
	// accepted harness. It re-enters the exact crash chain through
	// r_bin_load_io -> ... -> r_bin_object_set_items, selecting the mdmp
	// plugin by magic and dispatching its section/mem/string parsers over
	// the fuzz-controlled offset/length fields.
	if (fd >= 0) {
		// baseaddr=0, loadaddr=0, xtr_idx=0, rawstr=0, fileoffset=0, name=NULL
		r_bin_load_as(core->bin, NULL, 0, 0, 0, fd, 0, 0, NULL);
		// Drive the parsed object a second way: r_bin_reload re-runs the
		// same object construction (another distinct public entry) so the
		// section/string parsers walk the file-controlled records again.
		r_bin_reload(core->bin, fd, 0);
	}

	free(buf);

	// Keep the fd/desc owned by the library; do not close what it still owns.
	// Clean up only bin files so state does not accumulate across inputs,
	// while leaving the core alive for fast re-entry.
	r_core_cmd0(core, "ob-*");

	return 0;
}