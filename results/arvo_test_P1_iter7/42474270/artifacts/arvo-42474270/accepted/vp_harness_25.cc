#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <r_core.h>

// H4: r_bin_object_set_items.
//
// Route-in requirement: this set has only ever reached r_bin_object_set_items
// through cmd_open_bin ("oba") / r_core_cmdf("o malloc://..."). To add a NEW
// route we open the same PoC bytes through a DIFFERENT public entry point that
// no accepted harness calls: r_bin_open() (libr/bin/bin.c:213). That API opens
// a file by URI on the RBin object directly (bypassing the RCore cmd_open_bin
// string path), and from there drives r_bin_open_io -> r_bin_file_new_from_bytes
// -> r_bin_object_new -> r_bin_object_set_items exactly the same region, but via
// a call chain the existing set never walked.
//
// We keep the reference harness's byte-to-API mapping intact for the PoC:
// write (data,size) verbatim into a malloc:// io object of exactly `size` bytes,
// no prefix, no re-encoding, then let the bin layer parse the whole ELF. The
// fuzzer mutates the full ELF container (section headers, e_shoff/e_shnum,
// .comment extents) which is exactly the field set controlling the root cause.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size == 0 || size > (64 * 1024 * 1024)) {
		return 0;
	}

	static RCore *core = NULL;
	if (!core) {
		core = r_core_new ();
		if (!core) {
			return 0;
		}
	}

	// Open an io-backed buffer of exactly `size` bytes and fill it verbatim
	// with the PoC/mutated bytes -- same mapping as the reference harness.
	char uri[64];
	snprintf (uri, sizeof (uri), "malloc://%zu", size);

	RIODesc *desc = r_io_open_nomap (core->io, uri, R_PERM_RW, 0644);
	if (!desc) {
		return 0;
	}
	r_io_desc_write (desc, (const ut8 *)data, (int)size);

	// NEW ROUTE: drive the bin layer via the public r_bin_open() entry point,
	// not via the RCore "oba"/cmd_open_bin string path. r_bin_options_init +
	// r_bin_open_io are reached through r_bin_open here.
	RBinOptions opt;
	r_bin_options_init (&opt, desc->fd, 0, 0, core->bin->rawstr);
	opt.fd = desc->fd;

	// r_bin_open takes a file URI; pass the same uri so the bin layer resolves
	// the already-open descriptor and parses the buffer, running every plugin
	// callback (info -> Elf32_r_bin_elf_compiler) through r_bin_object_set_items.
	r_bin_open (core->bin, uri, &opt);

	// Second, distinct route into the same region that no accepted harness
	// walks: r_bin_reload re-parses the current fd through r_bin_open_io again,
	// re-driving r_bin_object_set_items on the same bytes with a different
	// loadaddr/baseaddr -- exercising whether the comment-section bound check
	// holds across a reload path.
	r_bin_reload (core->bin, desc->fd, 0);

	r_io_desc_close (desc);
	return 0;
}