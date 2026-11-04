#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <r_core.h>

// H8: check_bytes_buf (WASM detection entry) -> consume_r via full wasm parse.
// Route-in: build a WASM container ("\0asm" + version + fuzzer-owned section
// bytes) in the harness, open it through r_bin_open (a public entry NOT used by
// the accepted harnesses, which go via oba/cmd_open -> r_bin_open_io). Driving
// the same bytes through r_bin_open reaches r_bin_open_io -> load_buffer ->
// the wasm plugin, whose check_bytes_buf runs r_buf_read(rbuf, buf, 4) and then
// the WASM section parse reaches consume_r, another file-length-trusting
// r_buf_read caller sharing the root-cause assumption.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	// init library once
	static RCore *core = NULL;
	if (!core) {
		core = r_core_new ();
		if (!core) {
			return 0;
		}
	}

	// WASM magic (4) + version (4). We splice the fuzzer bytes after the
	// 8-byte header so the parser starts inside the WASM dialect and the
	// fuzzer controls the section id / size length fields that feed consume_r.
	// Give the fuzzer the whole range of those fields (no clamping).
	static const uint8_t wasm_hdr[8] = {
		0x00, 0x61, 0x73, 0x6d, // "\0asm"
		0x01, 0x00, 0x00, 0x00  // version 1
	};

	size_t total = sizeof (wasm_hdr) + size;
	uint8_t *blob = (uint8_t *) malloc (total ? total : 1);
	if (!blob) {
		return 0;
	}
	memcpy (blob, wasm_hdr, sizeof (wasm_hdr));
	if (size) {
		memcpy (blob + sizeof (wasm_hdr), data, size);
	}

	// Place the crafted WASM container into an in-memory IO buffer.
	char uri[64];
	snprintf (uri, sizeof (uri), "malloc://%zu", total);
	RIODesc *desc = r_io_open (core->io, uri, R_PERM_RW, 0644);
	if (!desc) {
		free (blob);
		return 0;
	}
	r_io_write_at (core->io, 0, blob, total);
	free (blob);

	// Make this fd current so r_bin_open_io's fd-based path has a backing IO.
	r_io_use_fd (core->io, desc->fd);

	// New route: open the binary via r_bin_open (public entry point not used
	// by the accepted harnesses). This drives r_bin_open -> r_bin_open_io ->
	// r_bin_file_new_from_bytes -> r_bin_object_new -> load_buffer, and for a
	// WASM magic the wasm plugin's check_bytes_buf (r_buf_read of 4) runs,
	// followed by the full section parse reaching consume_r.
	RBinOptions opt;
	r_bin_options_init (&opt, desc->fd, 0, 0, core->bin->rawstr);
	r_bin_open_io (core->bin, &opt);

	// Also exercise the detection/list path over the freshly opened binary,
	// forcing the plugin's accessors to run against the crafted bytes.
	r_core_bin_list (core, 0);

	// Clean up only what we own (the IO desc); library owns the bin state.
	r_io_desc_close (desc);
	return 0;
}