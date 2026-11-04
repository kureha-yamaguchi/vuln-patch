#include <stdio.h>
#include <r_core.h>

#include <cstdint>
#include <cstddef>
#include <cstdlib>
#include <cstring>

// H4: r_bin_object_set_items (libr/bin/obj.c) — the dispatcher that
// unconditionally invokes every cp->* callback on the freshly loaded
// object without re-validating that plugin outputs stay inside the buffer.
//
// The accepted harness reaches this site via the "oba 0" command path
// (cmd_open -> cmd_open_bin -> r_bin_load_io). This harness opens a NEW
// route into the same region through DIFFERENT public entry points that
// the current set never calls:
//   - r_bin_reload        (libr/bin/bin.c)  -> r_bin_load_io
//   - r_bin_load_as       (libr/bin/bin.c)  -> r_bin_load_io
// both of which flow r_bin_load_io -> r_bin_load_io2 ->
// r_bin_file_new_from_bytes -> r_bin_object_new -> r_bin_object_set_items,
// invoking cp->sections / cp->strings / cp->info on the file-controlled
// buffer. Any plugin whose callback overreads (mdmp, pe, ...) is reached
// identically here, so a fix limited to mdmp will not protect this path.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 16) {
		return 0;
	}

	// Build the variant container in the harness: keep the MDMP magic so
	// the minidump plugin (same dialect as the PoC) is selected, but splice
	// the fuzz bytes into the directory/offset fields so libFuzzer drives
	// the controlling RVA/length fields straight into the region.
	//
	// We give the fuzzer the whole range: only the 4 magic bytes are fixed,
	// everything else (version, stream count, stream RVA, sizes) is carved
	// from the fuzz input unclamped. The PoC already starts with "MDMP..."
	// so it survives this mapping unchanged.
	size_t buf_sz = size;
	uint8_t *buf = (uint8_t *) malloc (buf_sz);
	if (!buf) {
		return 0;
	}
	memcpy (buf, data, buf_sz);

	// Force the minidump magic so the mdmp plugin's sections()/strings()
	// callbacks are the ones r_bin_object_set_items dispatches to.
	buf[0] = 'M';
	buf[1] = 'D';
	buf[2] = 'M';
	buf[3] = 'P';

	RCore *core = r_core_new ();
	if (!core) {
		free (buf);
		return 0;
	}

	// Same bytes->API mapping as the reference harness: malloc:// buffer
	// written at offset 0 (no length prefix, no re-encoding).
	r_core_cmdf (core, "o malloc://%d", (int) buf_sz);
	r_io_write_at (core->io, 0, buf, buf_sz);

	int fd = r_io_fd_get_current (core->io);

	// NEW ROUTE 1: r_bin_reload — a public bin entry point not exercised by
	// any accepted harness. It calls r_bin_load_io directly, which reaches
	// r_bin_object_set_items -> cp->sections / cp->strings on this buffer.
	if (fd >= 0) {
		r_bin_reload (core->bin, fd, 0);
	}

	// NEW ROUTE 2: r_bin_load_as — another un-exercised public entry point
	// into the same region; drives the same buffer through a distinct caller
	// of r_bin_load_io, letting the dispatcher run every callback again
	// (re-entrant use of the same parsed container).
	if (fd >= 0) {
		r_bin_load_as (core->bin, "malloc://reload", 0, 0, 0, fd, core->bin->rawstr, 0, NULL);
	}

	r_core_free (core);
	free (buf);
	return 0;
}