#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdio.h>
#include <r_core.h>

// H5: open a route into r_bin_open_io directly (not via the "oba" command path
// the reference harness uses). We set up an in-memory RIO desc holding the fuzz
// bytes, initialise RBinOptions with a carved loadaddr/baseaddr, and call
// r_bin_open_io so that opt->sz (derived from fd_size) and the size-clamp logic
// are driven by the fuzzer. This reaches r_bin_file_new_from_bytes ->
// r_bin_object_new -> r_bin_object_set_items -> info -> Elf32_r_bin_elf_compiler
// along a different entry path than any accepted harness.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 8) {
		return 0;
	}

	// Carve controlling fields for the r_bin_open_io site from the LAST bytes,
	// so the ELF container bytes at the front (which the PoC shapes) stay intact
	// and are fed to the API exactly like the reference harness does.
	// baseaddr/loadaddr influence the seek/read in r_bin_open_io; give the
	// fuzzer the whole range rather than clamping to a "safe" value.
	ut64 baseaddr = 0;
	ut64 loadaddr = 0;
	memcpy (&baseaddr, data + size - 8, 8);
	if (size >= 16) {
		memcpy (&loadaddr, data + size - 16, 8);
	}

	RCore *core = r_core_new ();
	if (!core) {
		return 0;
	}

	// Build an in-memory file holding the fuzz payload. Keep the PoC byte->API
	// mapping: the whole (data,size) is the file content, no prefix consumed,
	// no re-encoding. malloc:// of the exact size mirrors the reference harness.
	char uri[64];
	snprintf (uri, sizeof (uri), "malloc://%u", (unsigned) size);

	RIODesc *desc = r_io_open (core->io, uri, R_PERM_RW, 0644);
	if (!desc) {
		r_core_free (core);
		return 0;
	}

	// Write the real payload into the backing memory.
	r_io_write_at (core->io, 0, data, size);
	r_io_use_fd (core->io, desc->fd);

	// Drive the H5 entry point directly: construct RBinOptions against this fd
	// and let r_bin_open_io compute/clamp opt->sz from fd_size. opt->sz == 0
	// here so r_bin_open_io falls back to file_sz, exercising the clamp path
	// that seeds the trust-the-size assumption downstream.
	RBinOptions opt;
	r_bin_options_init (&opt, desc->fd, baseaddr, loadaddr, core->bin->rawstr);
	r_bin_open_io (core->bin, &opt);

	// Second entry path variant: force a reload through the io plugin, another
	// caller of r_bin_open_io that recomputes sizes independently. This probes
	// whether a re-entered open sees a differently-sized buffer vs. the trusted
	// section extents.
	r_bin_reload (core->bin, desc->fd, baseaddr);

	// Metamorphic / oracle: after a successful bin open, the object's reported
	// obj_size must never exceed the backing buffer size. r_bin_object_new sets
	// o->obj_size = (bytes_sz >= sz+offset)? sz : 0, so a loaded object claiming
	// a size larger than its buffer indicates the size/offset arithmetic that
	// underlies this bug has been violated upstream.
	RBinFile *bf = core->bin ? r_bin_cur (core->bin) : NULL;
	if (bf && bf->o && bf->buf) {
		ut64 bufsz = r_buf_size (bf->buf);
		if (bf->o->obj_size > bufsz) {
			fprintf (stderr,
				"[oracle:objsize] obj_size=%" PFMT64u
				" exceeds buffer size=%" PFMT64u "\n",
				(ut64) bf->o->obj_size, bufsz);
			std::abort ();
		}
	}

	r_core_free (core);
	return 0;
}