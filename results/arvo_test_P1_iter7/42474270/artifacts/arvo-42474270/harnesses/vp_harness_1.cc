#include <stdio.h>
#include <r_core.h>

#include <cstdint>
#include <cstddef>
#include <cstdlib>
#include <cstring>

// H2: info (libr/bin/p/bin_elf.inc) — drive the o/bin open path so info() is
// reached via r_bin_object_set_items with a mutated ELF32 whose section table
// (shoff/shnum/shstrndx and per-section sh_size/sh_offset) is owned by the
// fuzzer. The comment-section extractor (Elf32_r_bin_elf_compiler) trusts the
// declared section size/offset; this harness builds a valid ELF32 shell that
// takes the 32-bit branch and splices the fuzz bytes into the section-header
// region so info() dereferences a comment section whose extent exceeds the
// buffer.
//
// We keep the reference harness's bytes-to-API mapping: the full (data,size)
// buffer is written into a malloc:// io object and loaded through the same
// "oba" / bin-open path. The recorded PoC therefore remains a valid seed.
// We do NOT clamp the controlling fields — the fuzzer supplies them raw.

// 32-bit ELF structural offsets (ELF header)
#define EI_NIDENT      16
#define E_SHOFF_OFF    0x20  /* Elf32_Off  e_shoff   */
#define E_SHENTSIZE_OFF 0x2e /* Elf32_Half e_shentsize */
#define E_SHNUM_OFF    0x30  /* Elf32_Half e_shnum   */
#define E_SHSTRNDX_OFF 0x32  /* Elf32_Half e_shstrndx */

static void w16(uint8_t *p, uint16_t v) {
	p[0] = (uint8_t)(v & 0xff);
	p[1] = (uint8_t)((v >> 8) & 0xff);
}
static void w32(uint8_t *p, uint32_t v) {
	p[0] = (uint8_t)(v & 0xff);
	p[1] = (uint8_t)((v >> 8) & 0xff);
	p[2] = (uint8_t)((v >> 16) & 0xff);
	p[3] = (uint8_t)((v >> 24) & 0xff);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	static RCore *core = NULL;
	if (!core) {
		core = r_core_new ();
		if (!core) {
			return 0;
		}
		// Enable bin processing including sections/strings/classes so that
		// r_bin_object_set_items invokes the full set of cp-> callbacks
		// (info, sections, symbols) on the parsed object.
		r_config_set_i (core->config, "bin.rawstr", 0);
	}

	if (size < 64) {
		return 0;
	}

	// Build the ELF32 container in-harness. Start from a copy of the fuzz
	// bytes so unmutated regions remain attacker-controlled, then stamp the
	// fixed magic/class/version fields that force the 32-bit ELF branch.
	size_t buflen = size;
	uint8_t *buf = (uint8_t *) malloc (buflen);
	if (!buf) {
		return 0;
	}
	memcpy (buf, data, buflen);

	// --- ELF e_ident: make the ELF plugin accept this as ELFCLASS32 ---
	buf[0] = 0x7f;
	buf[1] = 'E';
	buf[2] = 'L';
	buf[3] = 'F';
	buf[4] = 1;    // EI_CLASS = ELFCLASS32
	buf[5] = 1;    // EI_DATA  = ELFDATA2LSB (little endian)
	buf[6] = 1;    // EI_VERSION = EV_CURRENT
	// leave remaining e_ident padding to the fuzzer

	// e_type / e_machine / e_version — keep benign defaults so the header
	// passes basic sanity, but do not touch section-table control fields.
	w16 (buf + 0x10, 2);   // e_type = ET_EXEC
	w16 (buf + 0x12, 3);   // e_machine = EM_386
	w32 (buf + 0x14, 1);   // e_version = EV_CURRENT

	// e_ehsize / e_phentsize left as-is from fuzz bytes; ensure section entry
	// size is the canonical 40 bytes so shnum*shentsize arithmetic is the
	// exact path the extractor walks.
	w16 (buf + E_SHENTSIZE_OFF, 40); // Elf32_Shdr size

	// --- The CONTROLLING fields: carve them explicitly from fuzz bytes and
	//     hand libFuzzer the whole range (no clamping). These decide whether
	//     the section table / comment section extent exceeds the buffer. ---
	// e_shoff   (section header table file offset)
	uint32_t shoff = (uint32_t) data[32]
		| ((uint32_t) data[33] << 8)
		| ((uint32_t) data[34] << 16)
		| ((uint32_t) data[35] << 24);
	// e_shnum   (number of section headers)
	uint16_t shnum = (uint16_t) (data[36] | ((uint16_t) data[37] << 8));
	// e_shstrndx (section header string table index)
	uint16_t shstrndx = (uint16_t) (data[38] | ((uint16_t) data[39] << 8));

	w32 (buf + E_SHOFF_OFF, shoff);
	w16 (buf + E_SHNUM_OFF, shnum);
	w16 (buf + E_SHSTRNDX_OFF, shstrndx);

	// If there is room, seed a ".comment" section name into the tail so the
	// shstrtab can resolve it to the compiler-extraction branch. The fuzzer
	// still owns the offsets that reference it.
	static const char kComment[] = ".comment";
	if (buflen >= sizeof (kComment)) {
		memcpy (buf + buflen - sizeof (kComment), kComment, sizeof (kComment));
	}

	// --- Drive the real public API, mirroring the reference harness's
	//     bytes-to-API mapping (malloc:// + write + bin open), but route the
	//     loaded object through the bin-open path that calls
	//     r_bin_object_set_items -> cp->info. ---
	r_core_cmdf (core, "o malloc://%d", (int) buflen);
	r_io_write_at (core->io, 0, buf, buflen);

	// "oba 0" opens the bin on the current fd from offset 0, which walks
	// cmd_open -> cmd_open_bin -> r_bin_open_io -> r_bin_file_new_from_bytes
	// -> r_bin_object_new -> r_bin_object_set_items -> cp->info.
	r_core_cmd0 (core, "oba 0");

	// Exercise additional info/section extraction routes on the same parsed
	// state, so mutations that only trip the secondary callbacks are caught.
	r_core_cmd0 (core, "i");   // file info -> info()
	r_core_cmd0 (core, "iS");  // sections
	r_core_cmd0 (core, "ic");  // classes / symbol-derived info

	// Tear down the opened file so each input starts clean and fast, but keep
	// the RCore alive across invocations (initialised once).
	r_core_cmd0 (core, "o-*");

	free (buf);
	return 0;
}