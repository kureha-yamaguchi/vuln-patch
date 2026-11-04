#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <stdio.h>
#include <r_core.h>

// Build a minimal ELFCLASS64 container with a .comment section whose
// sh_offset / sh_size are carved from the fuzz bytes, then drive it into
// the bin loader via a NEW route (r_bin_open_io / r_bin_open) so the
// 64-bit info() path reaches the Elf64 compiler-string extractor.

static void put16(uint8_t *p, uint16_t v) { p[0]=v&0xff; p[1]=(v>>8)&0xff; }
static void put32(uint8_t *p, uint32_t v) {
	p[0]=v&0xff; p[1]=(v>>8)&0xff; p[2]=(v>>16)&0xff; p[3]=(v>>24)&0xff;
}
static void put64(uint8_t *p, uint64_t v) {
	for (int i=0;i<8;i++) p[i]=(v>>(8*i))&0xff;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	// Need a few control bytes plus some payload room.
	if (size < 16) {
		return 0;
	}

	// Carve the controlling fields: comment section size/offset, section count.
	// Give libFuzzer the whole range (do NOT clamp to safe values) so the
	// stated assumption (comment extent within mapped buffer) can be violated.
	uint64_t comment_off = 0;
	uint64_t comment_sz  = 0;
	for (int i = 0; i < 4; i++) {
		comment_off = (comment_off << 8) | data[i];
		comment_sz  = (comment_sz  << 8) | data[4 + i];
	}
	uint16_t shnum = (uint16_t)(2 + (data[8] & 0x07)); // 2..9 section headers
	uint16_t shstrndx = (uint16_t)(data[9] % (shnum ? shnum : 1));

	// The remainder of the input becomes the file body / string payload so
	// the fuzzer's mutations flow into the comment region contents.
	const uint8_t *payload = data + 10;
	size_t payload_len = size - 10;

	// Layout:
	//   [0x00]            ELF64 header (64 bytes)
	//   [ehsize]          section string table contents
	//   [shoff]           section header table (shnum * 64 bytes)
	//   [after sht]       payload bytes (compiler/comment data)
	const size_t EHSIZE = 64;
	const size_t SHENTSIZE = 64;

	// A small, fixed section-string table containing names we reference.
	// Offsets within it: 0="" , 1=".shstrtab", 11=".comment"
	static const char shstr[] = "\0.shstrtab\0.comment\0";
	const size_t SHSTR_LEN = sizeof(shstr); // includes trailing NUL
	const size_t name_shstrtab = 1;
	const size_t name_comment  = 11;

	size_t shstr_off = EHSIZE;
	size_t shoff     = shstr_off + SHSTR_LEN;
	size_t sht_len   = (size_t)shnum * SHENTSIZE;
	size_t body_off  = shoff + sht_len;

	size_t total = body_off + payload_len;
	if (total < body_off) {
		return 0; // overflow guard
	}

	uint8_t *buf = (uint8_t *)calloc (1, total ? total : 1);
	if (!buf) {
		return 0;
	}

	// ---- ELF64 header ----
	buf[0] = 0x7f; buf[1] = 'E'; buf[2] = 'L'; buf[3] = 'F';
	buf[4] = 2; // EI_CLASS = ELFCLASS64  <-- the 64-bit branch
	buf[5] = 1; // EI_DATA  = ELFDATA2LSB
	buf[6] = 1; // EI_VERSION
	buf[7] = 0; // EI_OSABI
	// e_ident padding already zero
	put16 (buf + 16, 2);          // e_type = ET_EXEC
	put16 (buf + 18, 0x3e);       // e_machine = EM_X86_64
	put32 (buf + 20, 1);          // e_version
	put64 (buf + 24, 0);          // e_entry
	put64 (buf + 32, 0);          // e_phoff
	put64 (buf + 40, (uint64_t)shoff); // e_shoff
	put32 (buf + 48, 0);          // e_flags
	put16 (buf + 52, (uint16_t)EHSIZE);    // e_ehsize
	put16 (buf + 54, 0);          // e_phentsize
	put16 (buf + 56, 0);          // e_phnum
	put16 (buf + 58, (uint16_t)SHENTSIZE); // e_shentsize
	put16 (buf + 60, shnum);      // e_shnum
	put16 (buf + 62, shstrndx);   // e_shstrndx

	// ---- section string table contents ----
	memcpy (buf + shstr_off, shstr, SHSTR_LEN);

	// ---- section header table ----
	// Section 0: SHT_NULL (all zero) -- already zeroed by calloc.
	// Section 1..shnum-1: fill. We make one of them the .comment section
	// (progbits) with attacker-controlled offset/size, and the shstrndx
	// section a .shstrtab (strtab) pointing at our string table.
	for (uint16_t s = 1; s < shnum; s++) {
		uint8_t *sh = buf + shoff + (size_t)s * SHENTSIZE;
		if (s == shstrndx) {
			// .shstrtab
			put32 (sh + 0, (uint32_t)name_shstrtab); // sh_name
			put32 (sh + 4, 3);                        // sh_type = SHT_STRTAB
			put64 (sh + 8, 0);                        // sh_flags
			put64 (sh + 16, 0);                       // sh_addr
			put64 (sh + 24, (uint64_t)shstr_off);     // sh_offset
			put64 (sh + 32, (uint64_t)SHSTR_LEN);     // sh_size
		} else {
			// Treat every other section as a .comment-style PROGBITS whose
			// offset/size come straight from the fuzz input -- deliberately
			// unbounded so the comment extent can run past the buffer.
			put32 (sh + 0, (uint32_t)name_comment);   // sh_name = ".comment"
			put32 (sh + 4, 1);                        // sh_type = SHT_PROGBITS
			put64 (sh + 8, 0);                        // sh_flags
			put64 (sh + 16, 0);                       // sh_addr
			put64 (sh + 24, comment_off);             // sh_offset (attacker)
			put64 (sh + 32, comment_sz);              // sh_size   (attacker)
		}
		put32 (sh + 40, 0); // sh_link
		put32 (sh + 44, 0); // sh_info
		put64 (sh + 48, 1); // sh_addralign
		put64 (sh + 56, 0); // sh_entsize
	}

	// ---- body / payload ----
	if (payload_len) {
		memcpy (buf + body_off, payload, payload_len);
	}

	// ---- drive the loader through a NEW route ----
	RCore *core = r_core_new ();
	if (!core) {
		free (buf);
		return 0;
	}

	// Create an in-memory file and write our crafted ELF64 into it.
	char uri[64];
	snprintf (uri, sizeof (uri), "malloc://%zu", total);
	RIODesc *desc = r_io_open (core->io, uri, R_PERM_RW, 0644);
	if (desc) {
		r_io_desc_write (desc, buf, (int)total);

		// NEW ROUTE #1: call r_bin_open directly on the fd via RBinOptions.
		// This enters r_bin_open -> r_bin_open_io -> r_bin_file_new_from_bytes
		// -> r_bin_object_new -> r_bin_object_set_items -> info() on the
		// 64-bit ELF path -- a region entry point no accepted harness uses.
		RBinOptions opt;
		r_bin_options_init (&opt, desc->fd, 0, 0, core->bin->rawstr);
		r_bin_open_io (core->bin, &opt);

		// NEW ROUTE #2: exercise the info extraction once more via the
		// command path that re-runs object setup (obr rebase re-invokes
		// r_bin_object_set_items -> info on the same parsed 64-bit object).
		r_core_bin_rebase (core, 0);
	}

	r_core_free (core);
	free (buf);
	return 0;
}