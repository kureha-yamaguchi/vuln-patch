#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdio.h>
#include <r_core.h>

// H7: drive the MDMP load path (load_bytes / r_bin_mdmp_new_buf -> sections
// -> r_str_utf16_to_utf8) through a DIFFERENT public entry point than the
// reference harness. The reference uses r_core_cmdf("o malloc://..") +
// r_io_write_at + "oba 0". Here we open via r_core_file_open() (uncovered
// route-in reaching r_bin_load_io through r_core_file_do_load_for_io_plugin),
// and we ALSO exercise r_bin_reload on the same fd so a parse-time clamp
// (the suspected H7 fix site) is re-entered with attacker-controlled stream
// directory fields.
//
// We keep the PoC byte-to-API mapping intact: the raw (data,size) bytes are
// written verbatim into the malloc:// backing buffer, with the MDMP magic
// already present in the PoC. To let the fuzzer steer the stream directory
// offset/count fields (the H7 controlling fields), when the input already
// looks like an MDMP we leave the header as-is (so the PoC passes through
// unchanged) but still re-drive the reload path afterwards.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size == 0) {
		return 0;
	}

	RCore *core = r_core_new ();
	if (!core) {
		return 0;
	}

	// Build an in-memory file the same size as the input, exactly like the
	// reference harness, so the recorded PoC bytes land at the same offsets
	// and the MDMP plugin sees an identical buffer.
	char uri[64];
	snprintf (uri, sizeof (uri), "malloc://%zu", (size_t) size);

	// NEW ROUTE: open through r_core_file_open (public entry point that
	// reaches r_bin_load_io via r_core_file_do_load_for_io_plugin), instead
	// of the "o malloc://" command path the reference harness uses.
	RCoreFile *cf = r_core_file_open (core, uri, R_IO_READ | R_IO_WRITE, 0);
	if (!cf) {
		r_core_free (core);
		return 0;
	}

	// Write the raw fuzz bytes verbatim into the backing buffer — SAME
	// byte-to-API mapping as the reference harness (no re-encoding, no prefix).
	r_io_write_at (core->io, 0, data, size);

	int fd = r_io_fd_get_current (core->io);

	// First parse/load pass through the MDMP plugin on the raw buffer.
	// This drives r_bin_load_io -> r_bin_load_io2 -> r_bin_file_new_from_bytes
	// -> r_bin_object_new -> load_bytes (r_bin_mdmp_new_buf) -> set_items
	// -> sections -> r_str_utf16_to_utf8. Same crash site, new entry route.
	r_bin_load_io (core->bin, fd, 0, 0, 0, 0, NULL);

	// H7 variant: re-enter the parse path with r_bin_reload (uncovered
	// route-in). This re-runs load_bytes / r_bin_mdmp_new_buf and re-reads
	// the (possibly truncated) buffer, re-making the unchecked-RVA assumption
	// during parse — the suspected fix location for H7.
	r_bin_reload (core->bin, fd, 0);

	// And run the info/sections analysis command so the sections() callback
	// (and thus r_str_utf16_to_utf8 with the attacker-controlled len_src) is
	// definitely invoked on the parsed object.
	r_core_cmd0 (core, "ia");

	r_core_free (core);
	return 0;
}