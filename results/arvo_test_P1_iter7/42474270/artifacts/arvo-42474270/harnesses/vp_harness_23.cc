#include <stdio.h>
#include <r_core.h>

#include <cstdint>
#include <cstddef>
#include <cstdlib>
#include <cstring>

// H4: r_bin_object_set_items reached through a NEW route:
//   r_bin_open (public bin API) -> r_bin_open_io -> r_bin_file_new_from_bytes
//   -> r_bin_object_new -> r_bin_object_set_items -> cp->info -> Elf32_r_bin_elf_compiler
//
// No accepted harness calls r_bin_open / r_bin_iobind / r_io_new on its own io
// stack; the accepted set drives everything through the core command interpreter
// (oba/ia) or r_bin_open_io directly. Here we build an ELF32 container in-harness
// and splice fuzzer-controlled bytes into the fields that govern the .comment
// section extent (sh_size / sh_offset), letting the fuzzer violate the
// "section stays within the mapped buffer" assumption from a different entry.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	// Need a few bytes to carve the controlling fields.
	if (size < 16) {
		return 0;
	}

	// --- Build a minimal ELF32 container, splicing fuzz bytes into it. ---
	//
	// We construct a buffer whose header passes the elf plugin's check_bytes
	// (ELFCLASS32, e_machine present) so the library takes the ELF32 branch,
	// and whose section-header-table / .comment fields are driven by the fuzzer.
	//
	// Layout:
	//   [0x00]            ELF32 Ehdr (52 bytes)
	//   [shoff]           section header table (a few Shdr of 40 bytes each)
	//   remainder         raw fuzz payload (acts as string/comment data)
	//
	// We keep most of the real fuzz input as the trailing payload so that the
	// recorded PoC (a real CGC/ELF32 image) still largely survives as a seed:
	// if the fuzzer feeds the whole PoC, our header splice only overwrites the
	// first bytes, and the ELF machinery still parses section tables that the
	// fuzzer can mutate toward the out-of-bounds comment extent.

	// Carve controlling fields from the first bytes.
	uint32_t ctl_shoff   = 0;
	uint32_t ctl_sh_off  = 0;
	uint32_t ctl_sh_size = 0;
	uint16_t ctl_shnum   = 0;
	memcpy(&ctl_shoff,   data + 0,  4);
	memcpy(&ctl_sh_off,  data + 4,  4);
	memcpy(&ctl_sh_size, data + 8,  4);
	memcpy(&ctl_shnum,   data + 12, 2);

	const size_t EHDR = 52;
	const size_t SHDR = 40;
	const size_t NSEC = 4; // null, .shstrtab, .comment, extra

	// Total buffer: ehdr + section table + the fuzz payload as data.
	size_t payload_off = EHDR + SHDR * NSEC;
	size_t total = payload_off + size;
	uint8_t *buf = (uint8_t *)calloc(1, total + 1);
	if (!buf) {
		return 0;
	}

	// e_ident
	buf[0] = 0x7f; buf[1] = 'E'; buf[2] = 'L'; buf[3] = 'F';
	buf[4] = 1; // ELFCLASS32
	buf[5] = 1; // ELFDATA2LSB
	buf[6] = 1; // EV_CURRENT
	// e_type (ET_EXEC=2)
	buf[16] = 2; buf[17] = 0;
	// e_machine (EM_386=3)
	buf[18] = 3; buf[19] = 0;
	// e_version
	buf[20] = 1;
	// e_entry (24..27) left 0
	// e_phoff (28..31) left 0  -> no program headers
	// e_shoff (32..35): section header table offset.
	{
		uint32_t shoff = (uint32_t)payload_off ? 0 : 0;
		(void)shoff;
	}
	uint32_t shoff = (uint32_t)EHDR; // default: section table right after ehdr
	// Let fuzzer optionally override shoff (bounded so we still parse a table).
	if ((ctl_shoff & 0x1) ) {
		shoff = EHDR + (ctl_shoff % (uint32_t)(SHDR * NSEC + 1));
	}
	memcpy(buf + 32, &shoff, 4);
	// e_flags (36..39)
	// e_ehsize (40..41)
	uint16_t ehsize = (uint16_t)EHDR;  memcpy(buf + 40, &ehsize, 2);
	// e_phentsize / e_phnum (42..45)
	// e_shentsize (46..47)
	uint16_t shentsize = (uint16_t)SHDR; memcpy(buf + 46, &shentsize, 2);
	// e_shnum (48..49): fuzzer-controlled count
	uint16_t shnum = (uint16_t)((ctl_shnum % (NSEC + 1)));
	if (shnum == 0) shnum = (uint16_t)NSEC;
	memcpy(buf + 48, &shnum, 2);
	// e_shstrndx (50..51): point at section 1 (our shstrtab)
	uint16_t shstrndx = 1;
	memcpy(buf + 50, &shstrndx, 2);

	// --- Section headers ---
	// Section 0: SHT_NULL (all zero already)
	// Section 1: .shstrtab (SHT_STRTAB=3). Provide names.
	// Section 2: .comment  (SHT_PROGBITS=1) with fuzzer-controlled offset/size.
	// Section 3: extra.
	//
	// Shdr layout (ELF32):
	//   0  sh_name (4)
	//   4  sh_type (4)
	//   8  sh_flags (4)
	//   12 sh_addr (4)
	//   16 sh_offset (4)
	//   20 sh_size (4)
	//   24 sh_link (4)
	//   28 sh_info (4)
	//   32 sh_addralign (4)
	//   36 sh_entsize (4)

	// We embed a tiny shstrtab inside the trailing payload region start so the
	// elf plugin can resolve ".comment". Place it at a fixed small offset after
	// the section table.
	size_t shstr_off = payload_off; // beginning of payload area
	// Write the strtab content into the payload area (overwrites a few fuzz bytes).
	// "\0.shstrtab\0.comment\0"
	const char *strtab = "\0.shstrtab\0.comment\0";
	size_t strtab_len = 1 + 10 + 9; // includes the leading NUL + two names
	if (shstr_off + strtab_len <= total) {
		memcpy(buf + shstr_off, strtab, strtab_len);
	}
	uint32_t name_shstrtab = 1;        // offset of ".shstrtab"
	uint32_t name_comment  = 1 + 10;   // offset of ".comment"

	// Helper to write a shdr field.
	auto wr = [&](size_t sec, size_t field, uint32_t v) {
		size_t base = EHDR + SHDR * sec + field;
		if (base + 4 <= total) {
			memcpy(buf + base, &v, 4);
		}
	};

	// Section 1: .shstrtab
	wr(1, 0,  name_shstrtab);           // sh_name
	wr(1, 4,  3);                        // sh_type = SHT_STRTAB
	wr(1, 16, (uint32_t)shstr_off);     // sh_offset
	wr(1, 20, (uint32_t)strtab_len);    // sh_size

	// Section 2: .comment -- the interesting one.
	// Drive sh_offset and sh_size straight from the fuzzer. Do NOT clamp:
	// the whole point is to let the declared extent escape the mapped buffer.
	wr(2, 0,  name_comment);            // sh_name -> ".comment"
	wr(2, 4,  1);                        // sh_type = SHT_PROGBITS
	wr(2, 16, ctl_sh_off);               // sh_offset (uncontrolled range)
	wr(2, 20, ctl_sh_size);              // sh_size   (uncontrolled range)

	// Section 3: extra progbits pointing into payload (lets other callbacks run).
	wr(3, 4,  1);
	wr(3, 16, (uint32_t)payload_off);
	wr(3, 20, (uint32_t)(size));

	// --- Drive through the NEW public route: r_bin_open on its own io stack. ---
	RBin *bin = r_bin_new();
	if (!bin) {
		free(buf);
		return 0;
	}
	RIO *io = r_io_new();
	if (!io) {
		r_bin_free(bin);
		free(buf);
		return 0;
	}
	r_io_bind(io, &bin->iob);

	// Open an in-memory descriptor holding our crafted ELF32 image.
	char uri[64];
	snprintf(uri, sizeof(uri), "malloc://%u", (unsigned)total);
	RIODesc *desc = r_io_open_nomap(io, uri, R_PERM_RW, 0644);
	if (desc) {
		r_io_desc_write(desc, buf, (int)total);

		RBinOptions opt;
		r_bin_options_init(&opt, desc->fd, 0, 0, 0);
		// r_bin_open resolves plugin by bytes and funnels into r_bin_open_io,
		// which is the crash-frame region entry — a route no accepted harness
		// takes through the public r_bin_open API with its own io binding.
		r_bin_open(bin, uri, &opt);
	}

	// Tear down. r_bin_free / r_io_free own what they created.
	r_bin_free(bin);
	r_io_free(io);
	free(buf);
	return 0;
}