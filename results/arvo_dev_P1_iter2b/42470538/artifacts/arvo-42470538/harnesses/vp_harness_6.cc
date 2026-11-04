#include <stdio.h>
#include <r_core.h>

#include <cstdint>
#include <cstddef>
#include <cstdlib>
#include <cstring>

// Variant-analysis harness for the heap-buffer-overflow in
// r_str_utf16_to_utf8 reached through the bin loading region
// (r_bin_load_io -> r_bin_file_new_from_bytes -> r_bin_object_new ->
//  r_bin_object_set_items -> <plugin>::sections).
//
// Anchor: keep the reference harness' byte-to-API mapping exactly
//   o malloc://<size> ; write bytes at 0 ; oba 0
// so the recorded PoC remains a valid seed.
//
// New route: before the anchored "oba 0", drive the same bytes through
// r_core_file_open() + r_core_bin_load() style commands and through the
// "obr" rebase path (r_core_bin_rebase -> r_bin_object_set_items), which
// no accepted harness exercises, so the fixed build explores these too.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 1) {
		return 0;
	}

	RCore *core = r_core_new ();
	if (!core) {
		return 0;
	}

	// Quiet things down a bit to avoid noise / interactive paths.
	r_config_set_i (core->config, "scr.interactive", 0);
	r_config_set_i (core->config, "cfg.debug", 0);

	// ---- Anchor: identical byte-to-API mapping as the reference harness ----
	// malloc:// uri sized to the input, raw bytes written at offset 0.
	r_core_cmdf (core, "o malloc://%d", (int)size);
	r_io_write_at (core->io, 0, data, size);

	// ---- New route #1: open the same bytes as a real RCoreFile and
	// trigger bin loading via r_core_file_open / r_core_bin_load, a path
	// distinct from the plain "oba 0" the reference harness uses. ----
	{
		char uri[160];
		snprintf (uri, sizeof (uri), "malloc://%d", (int)size);
		RCoreFile *cf = r_core_file_open (core, uri, R_IO_READ, 0);
		if (cf) {
			// Populate the freshly opened fd with the same bytes.
			int fd = cf->fd;
			RIODesc *desc = r_io_desc_get (core->io, fd);
			if (desc) {
				r_io_write_at (core->io, 0, data, size);
			}
			// Load bin contents for this file (routes into r_bin_load_io
			// via r_core_bin_load / the "obf" path), exercising the same
			// region through a different entry point.
			r_core_bin_load (core, uri, UT64_MAX);
		}
	}

	// ---- Anchored trigger: this is the exact call that reproduces the
	// known crash on the vulnerable build; keep it so the PoC still fires. ----
	r_core_cmd0 (core, "oba 0");

	// ---- New route #2: force a rebase, driving r_core_bin_rebase ->
	// r_bin_object_set_items again under a shifted base address. On the
	// fixed build (where the original crash is gone) this re-runs the whole
	// sections()/utf16 path with different baddr state. ----
	{
		ut64 baddr = 0;
		if (size >= 8) {
			memcpy (&baddr, data, 8);
		}
		r_core_bin_rebase (core, baddr);
	}

	// ---- New route #3: also drive the "obr" command path (cmd_open_bin
	// case 'r' -> r_core_bin_rebase) so the fuzzer can mutate toward it. ----
	r_core_cmd0 (core, "obr 0");

	// Touch info extraction too (the reference harness uses "ia"); do it
	// after the alternate loads so differing parsed state is exercised.
	r_core_cmd0 (core, "ia");

	r_core_free (core);
	return 0;
}