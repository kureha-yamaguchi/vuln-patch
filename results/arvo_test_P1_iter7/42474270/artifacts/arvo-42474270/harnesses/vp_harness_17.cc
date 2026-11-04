#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <r_core.h>

// H2: reach ELF plugin info() via r_core_bin_load / r_core_file_open route
// (distinct from the accepted set's cmd_open_bin / oba / r_bin_open_io path).
// We build an ELF32 shell whose section-header fields (sh_size / sh_offset for
// a ".comment"-named section) are owned by the fuzzer, so the compiler-string
// extractor sees a comment extent that may exceed the mapped buffer.

static bool g_init = false;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (!g_init) {
		// one-time: nothing special; r_core_new initialises per-call below.
		g_init = true;
	}

	// Need a few bytes to carve controlling fields.
	if (size < 16) {
		return 0;
	}

	// ---- Build an ELF32 container the ELF plugin will accept, then splice
	// fuzzer-controlled section-table fields into it. We keep the ELF header /
	// program header fixed (right dialect) and let the fuzzer own the section
	// size/offset and shstrtab index -- exactly the fields that drive the
	// comment-section extent assumption.

	// Layout:
	//   [0x00]            ELF32 header (52 bytes)
	//   [0x34]            1 program header (32 bytes)   -> e_phoff=0x34
	//   [0x54]            section header table (3 * 40)  -> e_shoff=0x54
	//   [0xcc]            shstrtab contents
	//   [...]             .comment contents (raw fuzz payload tail)

	const uint32_t EHSIZE   = 52;
	const uint32_t PHOFF    = 0x34;
	const uint32_t PHENT    = 32;
	const uint32_t PHNUM    = 1;
	const uint32_t SHOFF    = PHOFF + PHENT * PHNUM; // 0x54
	const uint32_t SHENT    = 40;
	const uint32_t SHNUM    = 3; // null, .shstrtab, .comment
	const uint32_t SHTAB_SZ = SHENT * SHNUM;
	const uint32_t STRTAB_OFF = SHOFF + SHTAB_SZ; // shstrtab here

	// shstrtab: "\0.shstrtab\0.comment\0"
	const char shstr[] = "\0.shstrtab\0.comment";
	const uint32_t SHSTR_LEN = sizeof(shstr); // includes trailing NUL
	const uint32_t NAME_SHSTRTAB = 1;  // offset of ".shstrtab"
	const uint32_t NAME_COMMENT  = 11; // offset of ".comment"

	const uint32_t COMMENT_OFF = STRTAB_OFF + SHSTR_LEN;

	// Carve fuzzer-controlled fields.
	// comment_sz and comment_off are what we let the fuzzer drive FULLY.
	uint32_t carved_sz  = (uint32_t)data[0] | ((uint32_t)data[1] << 8) |
	                      ((uint32_t)data[2] << 16) | ((uint32_t)data[3] << 24);
	uint32_t carved_off = (uint32_t)data[4] | ((uint32_t)data[5] << 8) |
	                      ((uint32_t)data[6] << 16) | ((uint32_t)data[7] << 24);
	// shstrtab index is also fuzzer-owned (can point out of range).
	uint16_t carved_shstrndx = (uint16_t)(data[8] | (data[9] << 8));

	// Remaining fuzz bytes form the .comment payload (no re-encoding).
	const uint8_t *tail = data + 10;
	size_t tail_sz = size - 10;

	uint32_t total = COMMENT_OFF + (uint32_t)tail_sz;
	if (total < COMMENT_OFF) {
		return 0; // overflow guard on the container builder, not on the field
	}

	uint8_t *buf = (uint8_t *)calloc(1, total);
	if (!buf) {
		return 0;
	}

	// ---- ELF32 header ----
	// e_ident
	buf[0] = 0x7f; buf[1] = 'E'; buf[2] = 'L'; buf[3] = 'F';
	buf[4] = 1;    // EI_CLASS = ELFCLASS32
	buf[5] = 1;    // EI_DATA  = ELFDATA2LSB (little endian)
	buf[6] = 1;    // EI_VERSION
	// rest of ident zero
	// e_type = ET_EXEC (2)
	buf[16] = 2; buf[17] = 0;
	// e_machine = EM_386 (3)
	buf[18] = 3; buf[19] = 0;
	// e_version = 1
	buf[20] = 1; buf[21] = 0; buf[22] = 0; buf[23] = 0;
	// e_entry
	buf[24] = 0x00; buf[25] = 0x80; buf[26] = 0x04; buf[27] = 0x08;
	// e_phoff
	memcpy(buf + 28, &PHOFF, 4);
	// e_shoff
	memcpy(buf + 32, &SHOFF, 4);
	// e_flags
	// e_ehsize
	buf[40] = (uint8_t)(EHSIZE & 0xff); buf[41] = (uint8_t)(EHSIZE >> 8);
	// e_phentsize
	buf[42] = (uint8_t)(PHENT & 0xff); buf[43] = (uint8_t)(PHENT >> 8);
	// e_phnum
	buf[44] = (uint8_t)(PHNUM & 0xff); buf[45] = (uint8_t)(PHNUM >> 8);
	// e_shentsize
	buf[46] = (uint8_t)(SHENT & 0xff); buf[47] = (uint8_t)(SHENT >> 8);
	// e_shnum
	buf[48] = (uint8_t)(SHNUM & 0xff); buf[49] = (uint8_t)(SHNUM >> 8);
	// e_shstrndx -- fuzzer owned (index of .shstrtab is normally 1)
	buf[50] = (uint8_t)(carved_shstrndx & 0xff);
	buf[51] = (uint8_t)(carved_shstrndx >> 8);

	// ---- Program header (PT_LOAD) ----
	{
		uint8_t *ph = buf + PHOFF;
		uint32_t p_type = 1; // PT_LOAD
		memcpy(ph + 0, &p_type, 4);
		uint32_t p_offset = 0;
		memcpy(ph + 4, &p_offset, 4);
		uint32_t p_vaddr = 0x08048000;
		memcpy(ph + 8, &p_vaddr, 4);
		uint32_t p_paddr = 0x08048000;
		memcpy(ph + 12, &p_paddr, 4);
		uint32_t p_filesz = total;
		memcpy(ph + 16, &p_filesz, 4);
		uint32_t p_memsz = total;
		memcpy(ph + 20, &p_memsz, 4);
		uint32_t p_flags = 5; // R+X
		memcpy(ph + 24, &p_flags, 4);
		uint32_t p_align = 0x1000;
		memcpy(ph + 28, &p_align, 4);
	}

	// ---- Section header table ----
	// [0] NULL section (all zero)
	// [1] .shstrtab (SHT_STRTAB = 3)
	{
		uint8_t *sh = buf + SHOFF + SHENT * 1;
		uint32_t sh_name = NAME_SHSTRTAB;
		memcpy(sh + 0, &sh_name, 4);
		uint32_t sh_type = 3; // SHT_STRTAB
		memcpy(sh + 4, &sh_type, 4);
		// flags, addr zero
		uint32_t sh_offset = STRTAB_OFF;
		memcpy(sh + 16, &sh_offset, 4);
		uint32_t sh_size = SHSTR_LEN;
		memcpy(sh + 20, &sh_size, 4);
		// link, info, addralign, entsize zero/one
		uint32_t sh_addralign = 1;
		memcpy(sh + 32, &sh_addralign, 4);
	}
	// [2] .comment (SHT_PROGBITS = 1) -- fuzzer-controlled size/offset
	{
		uint8_t *sh = buf + SHOFF + SHENT * 2;
		uint32_t sh_name = NAME_COMMENT;
		memcpy(sh + 0, &sh_name, 4);
		uint32_t sh_type = 1; // SHT_PROGBITS
		memcpy(sh + 4, &sh_type, 4);
		// Give the fuzzer full control of sh_offset and sh_size -- these are
		// the fields that control whether the comment extent exceeds the
		// mapped buffer (the stated root cause). Do NOT clamp to safe values.
		memcpy(sh + 16, &carved_off, 4);
		memcpy(sh + 20, &carved_sz, 4);
		uint32_t sh_addralign = 1;
		memcpy(sh + 32, &sh_addralign, 4);
	}

	// ---- shstrtab contents ----
	memcpy(buf + STRTAB_OFF, shstr, SHSTR_LEN);

	// ---- .comment payload (raw fuzz tail, verbatim) ----
	if (tail_sz) {
		memcpy(buf + COMMENT_OFF, tail, tail_sz);
	}

	// ---- Drive it through the NEW route: open an in-memory fd, write the
	// container, then r_core_bin_load() -- which reaches the ELF info()
	// callback and r_bin_object_set_items -> the compiler-string extractor,
	// via a public entry point the accepted set does not use.
	RCore *core = r_core_new();
	if (!core) {
		free(buf);
		return 0;
	}

	char uri[64];
	snprintf(uri, sizeof(uri), "malloc://%u", total);

	// Open via r_core_file_open (route-in not exercised by the set).
	RCoreFile *cf = r_core_file_open(core, uri, R_PERM_RW, 0);
	if (cf) {
		r_io_write_at(core->io, 0, buf, total);
		// r_core_bin_load is the route-in we want: it calls info() and drives
		// r_bin_object_set_items on the ELF, reaching the compiler extractor.
		r_core_bin_load(core, uri, 0);
	}

	r_core_free(core);
	free(buf);
	return 0;
}