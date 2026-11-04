#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <r_core.h>

// H6: r_bin_object_new via an alternate public entry point (r_bin_reload /
// r_bin_load_as) instead of the from_bytes path exercised by the reference
// harness. We open an in-memory fd, splice fuzz bytes into an MDMP container,
// then drive r_bin on that fd through different public entry points so that
// r_bin_object_new -> r_bin_object_set_items -> sections() re-makes the
// unchecked-RVA assumption on a route the fix did not harden.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	static RCore *core = NULL;
	if (!core) {
		core = r_core_new ();
		if (!core) {
			return 0;
		}
	}

	// Build an MDMP container: fixed magic/version header that makes the
	// minidump plugin take its branch, then splice the fuzz bytes into the
	// body (stream directory offsets/counts, MemoryInfo/Module string RVAs).
	// Keep the whole payload mutable by the fuzzer; do not clamp offsets.
	const size_t HDR = 8;
	size_t total = HDR + size;
	ut8 *buf = (ut8 *) malloc (total ? total : 1);
	if (!buf) {
		return 0;
	}
	// 'MDMP' signature + version word (minidump magic).
	buf[0] = 'M'; buf[1] = 'D'; buf[2] = 'M'; buf[3] = 'P';
	buf[4] = 0x93; buf[5] = 0xa7; buf[6] = 0x08; buf[7] = 0x7f;
	if (size) {
		memcpy (buf + HDR, data, size);
	}

	// Open an in-memory fd sized to our container and write the bytes in.
	char uri[64];
	snprintf (uri, sizeof (uri), "malloc://%zu", total);
	RIODesc *desc = r_io_open_nomap (core->io, uri, R_IO_READ | R_IO_WRITE, 0644);
	if (!desc) {
		free (buf);
		return 0;
	}
	r_io_use_fd (core->io, desc->fd);
	r_io_write_at (core->io, 0, buf, total);
	free (buf);

	int fd = desc->fd;

	// Route 1 (new entry point): load bin from the fd directly via
	// r_bin_load_as -> r_bin_load_io -> r_bin_load_io2 ->
	// r_bin_file_new_from_bytes -> r_bin_object_new. This is the "from_fd"
	// style path, distinct from the reference harness's oba/ia command flow.
	r_bin_load_as (core->bin, NULL, UT64_MAX, 0, 0, fd, core->bin->rawstr,
			0, NULL);

	// Route 2 (another public entry point into r_bin_object_new): reload the
	// same fd. r_bin_reload -> r_bin_load_io re-parses the (possibly
	// truncated) buffer and re-runs set_items -> sections on it, re-making
	// the unchecked string-RVA assumption on a re-entrant path.
	r_bin_reload (core->bin, fd, UT64_MAX);

	// Route 3: drive the analysis command on whatever object got loaded so
	// that string/section callbacks that call r_str_utf16_to_utf8 fire.
	r_core_cmd0 (core, "ia");

	// Clean up the fd we own (library does not own this desc's lifecycle via
	// our explicit open here).
	r_core_file_close_fd (core, fd);
	r_bin_file_delete_all (core->bin);

	return 0;
}