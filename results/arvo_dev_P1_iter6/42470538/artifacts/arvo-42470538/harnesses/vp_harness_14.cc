#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdio.h>
#include <r_core.h>

// H9: cmd_open_bin via the 'ob' / 'oba' command family.
//
// Route: open the fuzz bytes as an in-memory file, then drive the bin
// (re)load through the 'ob' command family (oba <addr> / ob <fd>) which
// reaches cmd_open_bin -> r_bin_load_io -> r_bin_load_io2 ->
// r_bin_file_new_from_bytes -> r_bin_object_new -> r_bin_object_set_items
// -> mdmp sections() -> r_str_utf16_to_utf8.
//
// Unlike the reference harness (which calls "oba 0"), this one carves a
// file-controlled baseaddr/offset argument out of the fuzz input and feeds
// it to the 'oba <addr>' and 'ob <fd>' handlers, exercising the rebind /
// reload path of cmd_open_bin with a non-zero, attacker-controlled address,
// plus the 'obr' rebase path. This drives the same unvalidated mdmp
// section parsing through command entry points the reference harness does
// not use (oba <addr>, ob <fd>, obr <addr>), rather than the fixed "oba 0".

static void ensure_init(void) {
	// nothing global needed; RCore is created per-input below.
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 8) {
		return 0;
	}
	ensure_init();

	// Carve a file-controlled address argument from the first bytes.
	// Give libFuzzer the whole range -- do NOT clamp to a "safe" value.
	ut64 addr = 0;
	for (int i = 0; i < 8; i++) {
		addr = (addr << 8) | (ut64)data[i];
	}

	RCore *core = r_core_new ();
	if (!core) {
		return 0;
	}

	// Map the fuzz bytes into an in-memory file (same bytes-to-API mapping
	// as the reference harness: raw payload, no length prefix, no re-encode).
	r_core_cmdf (core, "o malloc://%u", (unsigned)size);
	r_io_write_at (core->io, 0, data, size);

	// Current fd of the just-opened malloc:// file.
	int fd = r_io_fd_get_current (core->io);

	// Route 1: 'oba <addr>' -- rebind/load bin from the already-open fd at a
	// file-controlled address. This reaches cmd_open_bin's 'a' handler ->
	// r_bin_load_io with a non-zero baseaddr, hitting mdmp sections.
	{
		char cmd[64];
		snprintf (cmd, sizeof (cmd), "oba 0x%" PFMT64x, addr);
		r_core_cmd0 (core, cmd);
	}

	// Route 2: 'ob <fd>' -- raise/select the binfile for this fd, a distinct
	// cmd_open_bin branch (' ' case) that re-dispatches the parsed object.
	if (fd >= 0) {
		char cmd[64];
		snprintf (cmd, sizeof (cmd), "ob %d", fd);
		r_core_cmd0 (core, cmd);
	}

	// Route 3: 'obr <addr>' -- rebase path (cmd_open_bin 'r' case ->
	// r_core_bin_rebase -> r_bin_object_set_items), driving the same
	// field-reading callbacks again with a file-controlled base address.
	{
		char cmd[64];
		snprintf (cmd, sizeof (cmd), "obr 0x%" PFMT64x, addr);
		r_core_cmd0 (core, cmd);
	}

	r_core_free (core);
	return 0;
}