#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <r_core.h>

// H3: drive an ELFCLASS64 container through a NEW route into the bin region.
// New route: build the file on disk via r_core_file_open + r_core_bin_load,
// (public entry points no accepted harness calls) so the 64-bit ELF info()
// path reaches the Elf64 compiler extractor rather than the 'oba 0' path
// used by prior harnesses. We anchor on the PoC byte-to-API mapping by
// also feeding (data,size) verbatim via malloc:// + r_io_write_at.

static RCore *g_core = NULL;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 1) {
		return 0;
	}
	if (!g_core) {
		g_core = r_core_new ();
		if (!g_core) {
			return 0;
		}
	}
	RCore *r = g_core;

	// --- Anchor: feed the raw PoC bytes to the bin loader exactly like the
	// reference harness (malloc:// buffer of Size, write (data,size) verbatim).
	r_core_cmdf (r, "o malloc://%d", (int)size);
	r_io_write_at (r->io, 0, data, size);

	// --- Build an ELFCLASS64 variant container so the fuzzer starts inside
	// the 64-bit dialect. Emit a fixed ELF64 header, splice fuzz bytes into
	// the section-header fields (sh_offset/sh_size of a .comment section),
	// then open it through a DIFFERENT public route: r_core_file_open +
	// r_core_bin_load (neither used by accepted harnesses).
	size_t cap = size + 0x400;
	unsigned char *buf = (unsigned char *)calloc (1, cap);
	if (buf) {
		size_t n = 0;
		// e_ident
		buf[0] = 0x7f; buf[1] = 'E'; buf[2] = 'L'; buf[3] = 'F';
		buf[4] = 2;    // EI_CLASS = ELFCLASS64
		buf[5] = 1;    // EI_DATA  = little endian
		buf[6] = 1;    // EI_VERSION
		// e_type (ET_EXEC=2)
		buf[16] = 2; buf[17] = 0;
		// e_machine (EM_X86_64 = 62)
		buf[18] = 62; buf[19] = 0;
		// e_version
		buf[20] = 1;
		// e_entry (8 bytes) left 0
		// e_phoff (8 bytes @ 0x20) left 0
		// e_shoff (8 bytes @ 0x28) = 0x40 (section headers right after header)
		buf[0x28] = 0x40;
		// e_flags @ 0x30
		// e_ehsize @ 0x34 = 64
		buf[0x34] = 64; buf[0x35] = 0;
		// e_phentsize @ 0x36 = 56
		buf[0x36] = 56; buf[0x37] = 0;
		// e_phnum @ 0x38 = 0
		// e_shentsize @ 0x3a = 64
		buf[0x3a] = 64; buf[0x3b] = 0;
		// e_shnum @ 0x3c = 3 (null, .shstrtab, .comment)
		buf[0x3c] = 3; buf[0x3d] = 0;
		// e_shstrndx @ 0x3e = 1
		buf[0x3e] = 1; buf[0x3f] = 0;

		// Section header table at 0x40. Each Elf64_Shdr is 64 bytes.
		// SH0: null section (all zero) at 0x40.
		// SH1: .shstrtab at 0x80.
		// SH2: .comment at 0xC0.
		size_t sh1 = 0x80;
		size_t sh2 = 0xC0;
		// string table placed at 0x140
		size_t strtab_off = 0x140;
		// names: offset 0 = "", 1 = ".shstrtab\0", 11 = ".comment\0"
		const char *s0 = "";
		(void)s0;
		// Build string table content
		size_t str_sh = strtab_off + 1; // offset of ".shstrtab" name
		size_t str_cmt = str_sh + 10;   // offset of ".comment" name
		// write names
		if (str_cmt + 9 < cap) {
			buf[strtab_off] = 0;
			memcpy (buf + str_sh, ".shstrtab", 9); buf[str_sh + 9] = 0;
			memcpy (buf + str_cmt, ".comment", 8); buf[str_cmt + 8] = 0;
		}

		// Helper to write a 32/64 LE value if in-bounds.
		#define PUT32(off, v) do { size_t _o=(off); if(_o+4<=cap){ buf[_o]=(unsigned char)((v)&0xff); buf[_o+1]=(unsigned char)(((v)>>8)&0xff); buf[_o+2]=(unsigned char)(((v)>>16)&0xff); buf[_o+3]=(unsigned char)(((v)>>24)&0xff);} } while(0)
		#define PUT64(off, v) do { size_t _o=(off); unsigned long long _v=(unsigned long long)(v); if(_o+8<=cap){ for(int _i=0;_i<8;_i++) buf[_o+_i]=(unsigned char)((_v>>(8*_i))&0xff);} } while(0)

		// SH1 .shstrtab
		PUT32 (sh1 + 0, 1);              // sh_name -> ".shstrtab"
		PUT32 (sh1 + 4, 3);              // sh_type = SHT_STRTAB
		PUT64 (sh1 + 8, 0);             // sh_flags
		PUT64 (sh1 + 16, 0);           // sh_addr
		PUT64 (sh1 + 24, strtab_off);  // sh_offset
		PUT64 (sh1 + 32, 0x40);        // sh_size (covers the small strtab)
		PUT32 (sh1 + 40, 0);           // sh_link
		PUT32 (sh1 + 44, 0);           // sh_info
		PUT64 (sh1 + 48, 1);           // sh_addralign
		PUT64 (sh1 + 56, 0);           // sh_entsize

		// SH2 .comment -- THIS is the attacker-controlled extent (H3 target).
		// Carve sh_offset and sh_size from the fuzz bytes; give the fuzzer the
		// whole range (NO clamp to buffer size), so the 64-bit compiler
		// extractor's trust-the-header assumption gets probed.
		unsigned long long cmt_off = 0;
		unsigned long long cmt_sz  = 0;
		if (size >= 16) {
			for (int i = 0; i < 8; i++) {
				cmt_off |= ((unsigned long long)data[i]) << (8 * i);
				cmt_sz  |= ((unsigned long long)data[8 + i]) << (8 * i);
			}
		} else {
			// Fall back to small derived values so we still reach the extractor.
			cmt_off = (unsigned long long)(strtab_off);
			cmt_sz  = (unsigned long long)(size + 0x100);
		}
		PUT32 (sh2 + 0, str_cmt - strtab_off + 0); // sh_name offset within strtab
		// Actually sh_name is an index into the string table section content,
		// which starts at strtab_off; name of .comment lives at (str_cmt - strtab_off).
		PUT32 (sh2 + 0, (unsigned)(str_cmt - strtab_off));
		PUT32 (sh2 + 4, 1);             // sh_type = SHT_PROGBITS
		PUT64 (sh2 + 8, 0);            // sh_flags
		PUT64 (sh2 + 16, 0);          // sh_addr
		PUT64 (sh2 + 24, cmt_off);    // sh_offset (attacker controlled)
		PUT64 (sh2 + 32, cmt_sz);     // sh_size   (attacker controlled)
		PUT32 (sh2 + 40, 0);          // sh_link
		PUT32 (sh2 + 44, 0);          // sh_info
		PUT64 (sh2 + 48, 1);          // sh_addralign
		PUT64 (sh2 + 56, 0);          // sh_entsize

		// Mix the remaining fuzz payload into the tail so mutations vary the
		// bytes the comment region may point at.
		if (size > 16) {
			size_t pay = size - 16;
			size_t dst = strtab_off + 0x40;
			size_t avail = (dst < cap) ? (cap - dst) : 0;
			if (pay > avail) pay = avail;
			memcpy (buf + dst, data + 16, pay);
			n = dst + pay;
		} else {
			n = strtab_off + 0x40;
		}
		if (n < 0x140) n = 0x140;

		#undef PUT32
		#undef PUT64

		// NEW ROUTE: write the crafted ELF64 to an in-memory io file and load
		// it through r_core_file_open + r_core_bin_load (public entry points
		// that no accepted harness uses), driving the 64-bit info() path.
		char uri[64];
		snprintf (uri, sizeof (uri), "malloc://%u", (unsigned)n);
		RCoreFile *cf = r_core_file_open (r, uri, R_PERM_RW, 0);
		if (cf) {
			RIODesc *desc = r_io_desc_get (r->io, cf->fd);
			if (desc) {
				r_io_desc_write (desc, buf, (int)n);
			}
			// This is the distinct route into r_bin_object_set_items -> info
			// for the ELFCLASS64 dialect.
			r_core_bin_load (r, NULL, 0);
		}
		free (buf);
	}

	// Also exercise r_bin_reload on the first (raw PoC) file to drive the
	// section/info callbacks again through the reload entry.
	r_core_cmd0 (r, "ob");

	return 0;
}