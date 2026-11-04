#include <stdio.h>
#include <r_core.h>

#include <cstdint>
#include <cstddef>
#include <cstdlib>
#include <cstring>

// H1: Elf32_r_bin_elf_compiler — reach the ELF32 comment-section compiler
// extractor through a DIFFERENT public route than the reference harness.
//
// Reference harness route:  o malloc:// ; oba 0 ; ia   (cmd_open_bin -> r_bin_open_io)
// This harness route:       r_io_open_at + r_bin_open  (public bin entry) and then
//                           r_core_bin_rebase, which is a SECOND, un-fuzzed caller of
//                           r_bin_object_set_items -> info -> Elf32_r_bin_elf_compiler.
//
// We also splice fixed ELF32 magic/ident bytes into the front of the buffer so the
// fuzzer starts inside the ELFCLASS32 dialect, while leaving the section-header
// fields (e_shoff/e_shnum and the .comment sh_offset/sh_size) entirely under the
// fuzzer's control -- those are the fields the crashing arithmetic trusts.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 64) {
		return 0;
	}

	// Build a buffer: enforce the ELF32 container prefix so the ELF plugin is
	// selected and takes the 32-bit path, then hand the fuzzer the rest.
	uint8_t *buf = (uint8_t *) malloc (size);
	if (!buf) {
		return 0;
	}
	memcpy (buf, data, size);

	// e_ident: 7f 'E' 'L' 'F', EI_CLASS=ELFCLASS32(1), EI_DATA=ELFDATA2LSB(1),
	// EI_VERSION=1. Keep the rest of e_ident from the fuzzer.
	buf[0] = 0x7f;
	buf[1] = 'E';
	buf[2] = 'L';
	buf[3] = 'F';
	buf[4] = 1; // ELFCLASS32  -> drives Elf32_* path (H1 variant)
	buf[5] = 1; // ELFDATA2LSB
	buf[6] = 1; // EV_CURRENT

	// e_type (0x10) and e_machine (0x12) left from fuzz bytes, but make e_type a
	// plausible object type so the header passes early sanity: ET_EXEC(2).
	buf[16] = 2;
	buf[17] = 0;
	// e_version (0x14) = 1
	buf[20] = 1;
	buf[21] = 0;
	buf[22] = 0;
	buf[23] = 0;
	// e_ehsize-ish and section-header entity fields (e_shoff @0x20, e_shnum @0x30,
	// e_shstrndx @0x32, sh_entsize fields in the section table) are deliberately
	// LEFT to the fuzzer so sh_offset/sh_size for .comment can extend past the
	// mapped buffer -- the stated root cause.

	RCore *core = r_core_new ();
	if (!core) {
		free (buf);
		return 0;
	}

	// Route in via an in-memory IO file, then bind the bin through the PUBLIC
	// r_bin_open entry (not r_bin_open_io / "oba" used by the reference harness).
	char uri[64];
	snprintf (uri, sizeof (uri), "malloc://%u", (unsigned) size);

	RIODesc *desc = r_io_open_at (core->io, uri, R_PERM_RW, 0644, 0);
	if (desc) {
		r_io_write_at (core->io, 0, buf, size);
		r_io_use_fd (core->io, desc->fd);

		// Public bin entry point: r_bin_open with options bound to the fd.
		RBinOptions opt;
		r_bin_options_init (&opt, desc->fd, 0, 0, core->bin->rawstr);
		// r_bin_open runs the io-plugin path -> r_bin_open_io ->
		// r_bin_file_new_from_bytes -> r_bin_object_new ->
		// r_bin_object_set_items -> info -> Elf32_r_bin_elf_compiler.
		r_bin_open (core->bin, uri, &opt);

		// Second, distinct caller of r_bin_object_set_items: r_core_bin_rebase.
		// This re-drives the same ELF32 comment-section extraction through a path
		// the reference harness never exercises.
		r_core_bin_rebase (core, 0x8000);

		// Touch a region function not yet exercised by the set.
		r_core_bin_list (core, 0);
	}

	r_core_free (core);
	free (buf);
	return 0;
}