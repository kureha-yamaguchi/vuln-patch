#include <stdio.h>
#include <r_core.h>

#include <cstdint>
#include <cstddef>
#include <cstdlib>
#include <cstring>
#include <unistd.h>

// Route: instead of the reference harness' "o malloc://N" + "oba 0" command
// path, the raw fuzz bytes are placed in a real file, opened through the
// public RIO API (r_io_open) as a separate descriptor, and handed straight to
// r_bin_open_io via RBinOptions. That reaches r_bin_file_new_from_bytes ->
// r_bin_object_new -> PE load_buffer -> bin_pe_init -> bin_pe_get_certificate
// -> r_buf_read_at/r_buf_read through an fd-based route that does not go
// through cmd_open_bin. Afterwards the same state is queried with
// r_core_cmd_str_pipe ("ia"), and the reference command route is replayed
// for comparison.

static bool write_tmp(const uint8_t *data, size_t size, char *path, size_t plen) {
	snprintf(path, plen, "/tmp/ia_fuzz_route_XXXXXX");
	int fd = mkstemp(path);
	if (fd < 0) {
		return false;
	}
	size_t off = 0;
	while (off < size) {
		ssize_t w = write(fd, data + off, size - off);
		if (w <= 0) {
			close(fd);
			unlink(path);
			return false;
		}
		off += (size_t)w;
	}
	close(fd);
	return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
	if (Size == 0) {
		return 0;
	}
	RCore *r = r_core_new();
	if (!r) {
		return 0;
	}

	char path[256];
	bool have_file = write_tmp(Data, Size, path, sizeof(path));

	if (have_file) {
		// New route: open the file directly as an RIO descriptor and feed
		// that fd into the bin loader.
		RIODesc *desc = r_io_open(r->io, path, R_PERM_R, 0);
		if (desc) {
			RBinOptions opt;
			r_bin_options_init(&opt, desc->fd, 0, 0, r->bin->rawstr);
			r_bin_open_io(r->bin, &opt);

			// Query the resulting bin state through the pipe-based
			// command string API.
			char *out = r_core_cmd_str_pipe(r, "ia");
			free(out);

			r_io_desc_close(desc);
		}
	}

	// Anchor route (same byte mapping as the reference harness).
	r_core_cmdf(r, "o malloc://%d", (int)Size);
	r_io_write_at(r->io, 0, Data, Size);
	r_core_cmd(r, "oba 0", 0);
	char *out2 = r_core_cmd_str_pipe(r, "ia");
	free(out2);

	r_core_free(r);
	if (have_file) {
		unlink(path);
	}
	return 0;
}