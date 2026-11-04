#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <r_core.h>

// H3: Drive an ELFCLASS64 container through the bin-open path so that the
// 64-bit info()/compiler extractor sees comment-section size/offset fields
// carved straight from the fuzzer. We open the in-memory buffer via a FRESH
// RBinOptions + r_bin_open_io path (a public entry not used by the accepted
// set), then also route through r_core_bin_rebase (which re-invokes
// r_bin_object_set_items -> info) as a NEW route into the region.

static RCore *g_core = NULL;

// Minimal ELF64 header + section header table layout offsets.
// We fix the magic/class/machine so the ELF plugin claims the buffer and
// takes the 64-bit path, then splice fuzz bytes into the section header
// extent fields that control the comment-section reads.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 16) {
		return 0;
	}

	if (!g_core) {
		g_core = r_core_new ();
		if (!g_core) {
			return 0;
		}
	}
	RCore *core = g_core;

	// Build an ELFCLASS64 container in-harness. Total scaffold size is fixed;
	// the fuzzer-controlled bytes are spliced into section header fields and
	// the trailing payload (where the .comment string region lives).
	//
	// ELF64 header: 64 bytes.
	// Section headers (Elf64_Shdr): 64 bytes each. Use 3 sections:
	//   [0] null, [1] .shstrtab, [2] .comment
	// String table region and payload follow.

	const size_t EHSIZE = 64;
	const size_t SHSIZE = 64;
	const size_t NSH = 3;
	const size_t shoff = EHSIZE;                 // section header table offset
	const size_t shtab_end = shoff + NSH * SHSIZE;
	// shstrtab content: "\0.shstrtab\0.comment\0"
	const char shstr[] = "\0.shstrtab\0.comment";
	const size_t shstr_len = sizeof (shstr); // includes trailing NUL

	// Payload region (fuzzer-controlled) goes after string table.
	const size_t payload_off = shtab_end + shstr_len;

	// How many payload bytes we take from the fuzz input.
	size_t payload_len = size;
	size_t total = payload_off + payload_len;
	if (total < payload_off + 1) {
		total = payload_off + 1;
		payload_len = 1;
	}

	ut8 *buf = (ut8 *) calloc (1, total);
	if (!buf) {
		return 0;
	}

	// --- ELF64 header ---
	buf[0] = 0x7f; buf[1] = 'E'; buf[2] = 'L'; buf[3] = 'F';
	buf[4] = 2;    // EI_CLASS = ELFCLASS64
	buf[5] = 1;    // EI_DATA  = ELFDATA2LSB (little endian)
	buf[6] = 1;    // EI_VERSION
	// rest of e_ident zeroed by calloc

	// e_type (2) = ET_EXEC, e_machine (2) = EM_X86_64 (62)
	buf[16] = 2; buf[17] = 0;
	buf[18] = 62; buf[19] = 0;
	// e_version (4)
	buf[20] = 1;
	// e_entry (8) offset 24 -> leave 0
	// e_phoff (8) offset 32 -> 0 (no program headers)
	// e_shoff (8) offset 40
	{
		ut64 v = shoff;
		memcpy (buf + 40, &v, sizeof (v));
	}
	// e_flags (4) offset 48
	// e_ehsize (2) offset 52
	buf[52] = (ut8) EHSIZE; buf[53] = 0;
	// e_phentsize (2) offset 54 -> 0
	// e_phnum (2) offset 56 -> 0
	// e_shentsize (2) offset 58
	buf[58] = (ut8) SHSIZE; buf[59] = 0;
	// e_shnum (2) offset 60
	buf[60] = (ut8) NSH; buf[61] = 0;
	// e_shstrndx (2) offset 62 -> section 1 (.shstrtab)
	buf[62] = 1; buf[63] = 0;

	// --- Section header helpers ---
	// Elf64_Shdr fields (offsets within a 64-byte shdr):
	//   0  sh_name    (4)
	//   4  sh_type    (4)
	//   8  sh_flags   (8)
	//   16 sh_addr    (8)
	//   24 sh_offset  (8)
	//   32 sh_size    (8)
	//   40 sh_link    (4)
	//   44 sh_info    (4)
	//   48 sh_addralign (8)
	//   56 sh_entsize (8)
	const size_t SH0 = shoff + 0 * SHSIZE; // null
	const size_t SH1 = shoff + 1 * SHSIZE; // .shstrtab
	const size_t SH2 = shoff + 2 * SHSIZE; // .comment

	// Section 0: all zero (null section) - already zeroed.

	// Section 1: .shstrtab
	{
		ut32 name = 1; // index of ".shstrtab" in shstr
		ut32 type = 3; // SHT_STRTAB
		ut64 off = shtab_end;
		ut64 sz = shstr_len;
		memcpy (buf + SH1 + 0, &name, sizeof (name));
		memcpy (buf + SH1 + 4, &type, sizeof (type));
		memcpy (buf + SH1 + 24, &off, sizeof (off));
		memcpy (buf + SH1 + 32, &sz, sizeof (sz));
	}
	// write the string table bytes
	memcpy (buf + shtab_end, shstr, shstr_len);

	// Section 2: .comment -- THIS is the attacker-controlled region.
	// sh_name points at ".comment" within shstr (index 11).
	{
		ut32 name = 11; // offset of ".comment" in shstr table
		ut32 type = 1;  // SHT_PROGBITS
		memcpy (buf + SH2 + 0, &name, sizeof (name));
		memcpy (buf + SH2 + 4, &type, sizeof (type));

		// Carve sh_offset and sh_size straight from the fuzz bytes --
		// give libFuzzer the whole range, do NOT clamp to the buffer.
		ut64 comment_off = payload_off;
		ut64 comment_sz = payload_len;
		if (size >= 32) {
			memcpy (&comment_off, data, sizeof (comment_off));
			memcpy (&comment_sz, data + 8, sizeof (comment_sz));
		} else {
			// smaller inputs: derive from available bytes, still unclamped-ish
			ut64 a = 0, b = 0;
			memcpy (&a, data, (size < 8) ? size : 8);
			if (size > 8) {
				memcpy (&b, data + 8, (size - 8 < 8) ? (size - 8) : 8);
			}
			comment_off = a ? a : payload_off;
			comment_sz = b ? b : payload_len;
		}
		memcpy (buf + SH2 + 24, &comment_off, sizeof (comment_off));
		memcpy (buf + SH2 + 32, &comment_sz, sizeof (comment_sz));
	}

	// Splice the remaining fuzz bytes into the payload region (the putative
	// .comment string body). Keep byte-for-byte mapping of the input.
	memcpy (buf + payload_off, data, payload_len);

	// --- Open it as an in-memory buffer and drive the bin-open path. ---
	char uri[64];
	snprintf (uri, sizeof (uri), "malloc://%zu", total);
	RIODesc *desc = r_io_open_nomap (core->io, uri, R_PERM_RW, 0);
	if (!desc) {
		free (buf);
		return 0;
	}
	r_io_fd_write_at (core->io, desc->fd, 0, buf, total);
	r_io_use_fd (core->io, desc->fd);

	// NEW ROUTE: construct RBinOptions and go through r_bin_open_io directly,
	// which walks r_bin_file_new_from_bytes -> r_bin_object_new ->
	// r_bin_object_set_items -> info (64-bit compiler extractor).
	RBinOptions opt;
	r_bin_options_init (&opt, desc->fd, 0, 0, core->bin->rawstr);
	r_bin_open_io (core->bin, &opt);

	// Also exercise r_core_bin_rebase, a public entry NOT in the accepted set,
	// which re-drives r_bin_object_set_items -> info along a different path.
	r_core_bin_rebase (core, 0x8048000);

	// Tear down the bin state for this input without freeing the core so the
	// fuzzer stays fast. Reloading on a fresh fd each iteration keeps state
	// bounded; closing the desc releases the io-side buffer the lib owns.
	r_io_desc_close (desc);

	free (buf);
	return 0;
}