#include <stdio.h>
#include <r_core.h>

#include <cstdint>
#include <cstddef>
#include <cstdlib>
#include <cstring>

// H5: reach r_bin_load_io2 -> r_bin_file_new_from_bytes -> r_bin_object_new
// through the PUBLIC entry points r_bin_load / r_bin_load_as (which call
// r_bin_load_io), NOT through the cmd 'oba' path the accepted harnesses use.
// Build an mdmp container in-harness so the fuzzer starts inside the right
// dialect; the stream directory offsets/counts are controlled by the fuzz
// bytes so the truncation/full-size retry logic in r_bin_load_io2 and the
// unbounded UTF-16 string read in bin_mdmp sections() are exercised.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	// Need enough bytes to form a meaningful minidump header.
	if (size < 32) {
		return 0;
	}

	RCore *core = r_core_new ();
	if (!core) {
		return 0;
	}

	// Compose the container: fixed 'MDMP' magic so the mdmp plugin is picked,
	// then splice the fuzz bytes directly behind it so that the stream
	// directory RVA/count/offset fields (which bin_mdmp derives string
	// pointers from) are fully fuzzer-controlled. We intentionally do NOT
	// clamp those fields to anything safe.
	size_t total = size + 4;
	ut8 *buf = (ut8 *) malloc (total);
	if (!buf) {
		r_core_free (core);
		return 0;
	}
	memcpy (buf, "MDMP", 4);
	memcpy (buf + 4, data, size);

	// Open an in-memory RIO desc over the composed bytes.
	char uri[64];
	snprintf (uri, sizeof (uri), "malloc://%u", (unsigned) total);
	RIODesc *desc = r_io_open_nomap (core->io, uri, R_IO_READ | R_IO_WRITE, 0644);
	if (!desc) {
		free (buf);
		r_core_free (core);
		return 0;
	}
	r_io_use_fd (core->io, desc->fd);
	r_io_write_at (core->io, 0, buf, total);
	free (buf);

	int fd = desc->fd;

	// Carve a couple of controlling knobs from the leading fuzz bytes so the
	// fuzzer can steer baseaddr / loadaddr directly into r_bin_load_io2's
	// sz = R_MIN(file_sz, sz) / calloc / fd_read_at logic. Give it the whole
	// range (no masking to "safe" values).
	ut64 baseaddr = 0;
	ut64 loadaddr = 0;
	if (size >= 16) {
		memcpy (&baseaddr, data, 8);
		memcpy (&loadaddr, data + 8, 8);
	}

	// NEW ROUTE #1: r_bin_load -> r_bin_load_io -> r_bin_load_io2.
	// This public entry point is not driven by any accepted harness; it
	// reaches r_bin_file_new_from_bytes / r_bin_object_new / set_items /
	// sections() independently of the cmd dispatcher.
	(void) r_bin_load (core->bin, NULL, baseaddr, loadaddr, 0, fd, core->bin->rawstr);

	// NEW ROUTE #2: r_bin_load_as -> r_bin_load_io -> r_bin_load_io2, forcing
	// the mdmp plugin by name and supplying a file offset, which exercises the
	// offset-vs-bytes_sz assumption in r_bin_object_new along a distinct path.
	int fileoffset = 0;
	if (size >= 20) {
		memcpy (&fileoffset, data + 16, 4);
	}
	(void) r_bin_load_as (core->bin, NULL, baseaddr, loadaddr, 0, fd,
		core->bin->rawstr, fileoffset, "mdmp");

	r_core_free (core);
	return 0;
}