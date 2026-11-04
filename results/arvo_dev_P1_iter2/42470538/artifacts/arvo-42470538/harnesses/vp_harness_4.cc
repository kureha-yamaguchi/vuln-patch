#include <stdio.h>
#include <r_core.h>

#include <cstdint>
#include <cstddef>
#include <cstdlib>
#include <cstring>

// Route: open the malloc:// backing store directly through the public
// r_core_file_open() API (instead of the "o" command), map + fill it with the
// fuzz bytes, then load the binary with r_core_bin_load(), which goes through
// r_core_file_do_load_for_io_plugin -> r_bin_load_io -> r_bin_load_io2 ->
// r_bin_file_new_from_bytes -> r_bin_object_new -> r_bin_object_set_items ->
// plugin sections() -> r_str_utf16_to_utf8.
// After the load, query the parsed state through several info commands.
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size == 0 || size > (1 << 20)) {
		return 0;
	}
	RCore *r = r_core_new ();
	if (!r) {
		return 0;
	}

	char uri[64];
	snprintf (uri, sizeof (uri), "malloc://%d", (int)size);
	int perms = R_IO_READ | R_IO_WRITE;
	RCoreFile *f = r_core_file_open (r, uri, perms, 0);
	if (!f) {
		r_core_free (r);
		return 0;
	}
	int fd = f->fd;
	r_io_map_add (r->io, fd, perms, 0LL, 0LL, r_io_fd_size (r->io, fd), true);
	r_io_write_at (r->io, 0, data, (int)size);

	// Load the bin object via the io-plugin load path (not "oba").
	r_core_bin_load (r, NULL, UT64_MAX);

	// Exercise the parsed state through several consumers.
	r_core_cmd0 (r, "iS");
	r_core_cmd0 (r, "iSj");
	r_core_cmd0 (r, "ia");
	r_core_cmd0 (r, "iV");

	r_core_free (r);
	return 0;
}