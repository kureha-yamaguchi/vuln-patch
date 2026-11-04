#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdio.h>
#include <r_core.h>

// H8: cmd_search_bin (indexed caller of r_bin_load_io2)
// Route: load the fuzz bytes into an in-memory file, then issue a binary
// search command that reaches cmd_search_bin -> r_bin_load_io2 on the same
// bytes, re-parsing the (MDMP) container through a different entry than
// cmd_open_bin. The search "magic" / in-binary search mode walks the opened
// buffer and re-drives the bin loading chain.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size == 0) {
		return 0;
	}

	RCore *r = r_core_new ();
	if (!r) {
		return 0;
	}

	// Keep the reference harness byte-to-API mapping EXACTLY: open an
	// in-memory buffer sized to the input and write the raw bytes to
	// offset 0. The recorded PoC remains a valid seed this way.
	r_core_cmdf (r, "o malloc://%d", (int)size);
	r_io_write_at (r->io, 0, data, size);

	// Anchor-adjacent: ensure the bin subsystem binds to the opened file
	// via the bin-from-fd path (the same parse chain the PoC exercises).
	r_core_cmd0 (r, "oba 0");

	// EXPLORE (H8): drive the same bytes through the SEARCH-driven bin
	// reload path. "/m" performs a magic/signature search over the opened
	// buffer; the in-binary search machinery (cmd_search_bin) re-invokes
	// r_bin_load_io2 -> r_bin_file_new_from_bytes -> r_bin_object_new ->
	// r_bin_object_set_items -> sections() on the container, a second
	// caller of the crashing chain distinct from cmd_open_bin.
	//
	// We also set search to span the whole file so the reload path sees
	// the file-controlled directory/RVA fields rather than a clamped
	// window. These are plain config/command strings, so the fuzzer owns
	// the container bytes and all parse-relevant fields.
	r_core_cmd0 (r, "e search.in=raw");
	r_core_cmd0 (r, "e search.from=0");
	r_core_cmdf (r, "e search.to=%d", (int)size);

	// Magic search over the buffer: this walks signatures and can trigger
	// bin re-identification / reload on matched regions.
	r_core_cmd0 (r, "/m");

	// Binary/pattern search variants that route through the search bin
	// machinery and re-parse / inspect the loaded object.
	r_core_cmd0 (r, "/c");

	// Re-exercise the bin object from the search context: list and info
	// over the (re)loaded object force the sections/strings callbacks to
	// run again against the file-controlled offsets/lengths.
	r_core_cmd0 (r, "ib");
	r_core_cmd0 (r, "iS");
	r_core_cmd0 (r, "iz");

	// Finally, reload the bin for the current fd through r_bin_reload's
	// sibling path (another second caller of the same chain) so that on a
	// FIXED build the whole route still executes and the fuzzer can keep
	// exploring from here.
	{
		int fd = r_io_fd_get_current (r->io);
		if (fd >= 0) {
			r_bin_reload (r->bin, fd, 0);
		}
	}

	r_core_free (r);
	return 0;
}