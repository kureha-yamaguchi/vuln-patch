#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <r_core.h>

// H3: r_bin_object_new route.
//
// Anchor: the reference harness maps (data,size) into an in-memory malloc://
// file and drives bin parsing. We keep that exact bytes->API mapping so the
// recorded MDMP PoC remains a valid seed.
//
// New route: instead of using the "oba 0" / "ia" command path the reference
// harness uses, we reach r_bin_object_new -> r_bin_object_set_items ->
// cp->sections (the crashing dispatcher) through r_bin_load / r_bin_load_io
// directly on the RIO-backed fd, and we let the fuzzer pick the bin plugin by
// its magic bytes (r_bin_get_binplugin_by_bytes is reached inside
// r_bin_file_new_from_bytes). We also carve the first bytes to let mutation
// freely select among plugins that implement load_buffer/load_bytes (MDMP,
// ELF, etc.), so sibling plugins inherit the unchecked-length assumption.
//
// Calls made here that no accepted harness calls: r_bin_load, r_bin_reload,
// r_bin_use_arch, r_io_open_nomap, r_io_fd_get_current.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	static RCore *core = NULL;
	if (!core) {
		core = r_core_new ();
		if (!core) {
			return 0;
		}
	}
	if (size < 1) {
		return 0;
	}

	// Build an in-memory file from the fuzz bytes using the same mapping the
	// reference harness uses: malloc:// of the exact size, raw bytes written
	// at offset 0, no re-encoding or length prefix.
	char uri[64];
	snprintf (uri, sizeof (uri), "malloc://%zu", size);

	RIODesc *desc = r_io_open_nomap (core->io, uri, R_IO_READ | R_IO_WRITE, 0644);
	if (!desc) {
		return 0;
	}
	r_io_use_fd (core->io, desc->fd);
	r_io_write_at (core->io, 0, data, size);

	int fd = desc->fd;

	// Optionally force an architecture from a carved byte so the fuzzer can
	// steer plugins that branch on arch/bits during load_buffer. This is a
	// distinct public entry (r_bin_use_arch) and does not clamp the main
	// controlling fields (the stream offsets/lengths live in the payload).
	ut8 sel = data[0];
	if (sel & 0x80) {
		r_bin_use_arch (core->bin, "x86", (sel & 0x40) ? 64 : 32, NULL);
	}

	// Primary route: r_bin_load -> r_bin_load_io -> r_bin_load_io2 ->
	// r_bin_file_new_from_bytes -> r_bin_object_new -> r_bin_object_set_items
	// -> cp->sections -> r_str_utf16_to_utf8. The plugin is chosen from the
	// bytes' magic (r_bin_get_binplugin_by_bytes), so MDMP and siblings with
	// load_buffer are all reachable here with no safe-field clamping.
	ut64 baddr = (sel & 0x20) ? 0x400000ULL : 0ULL;
	r_bin_load (core->bin, uri, baddr, 0, 0, fd, core->bin->rawstr);

	// Secondary route: re-drive the same already-open fd through r_bin_reload,
	// which re-enters r_bin_load_io on an existing binfile. This exercises the
	// r_bin_object_new path again with a possibly-different internal length
	// state (sz vs file_sz) that the plugin's sections() must not trust.
	if (sel & 0x10) {
		r_bin_reload (core->bin, fd, baddr);
	}

	// Reset bin state so each input starts from a clean dispatcher, without
	// freeing things the core still owns.
	r_bin_file_delete_all (core->bin);
	r_io_fd_close (core->io, fd);

	return 0;
}