#include <stdio.h>
#include <r_core.h>

#include <cstddef>
#include <cstdint>

static uint32_t read_le32(const uint8_t *p) {
	return uint32_t(p[0]) | (uint32_t(p[1]) << 8) |
		(uint32_t(p[2]) << 16) | (uint32_t(p[3]) << 24);
}

static void put_be16(uint8_t *p, uint16_t v) {
	p[0] = uint8_t(v >> 8);
	p[1] = uint8_t(v);
}

static void put_be32(uint8_t *p, uint32_t v) {
	p[0] = uint8_t(v >> 24);
	p[1] = uint8_t(v >> 16);
	p[2] = uint8_t(v >> 8);
	p[3] = uint8_t(v);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 40 || size > 65536) {
		return 0;
	}

	// Keep the seed bytes intact as section contents. The seed's ELF
	// section-table offset supplies an initially in-range section length;
	// mutations can exercise the full 32-bit length and offset fields.
	const uint32_t comment_size = read_le32(data + 32);
	const uint32_t comment_offset = 0x200u + read_le32(data + 36);

	uint8_t header[52] = {};
	header[0] = 0x7f;
	header[1] = 'E';
	header[2] = 'L';
	header[3] = 'F';
	header[4] = 1; // ELFCLASS32
	header[5] = 2; // ELFDATA2MSB
	header[6] = 1; // EV_CURRENT
	put_be16(header + 16, 1);     // ET_REL
	put_be16(header + 18, 20);    // EM_PPC
	put_be32(header + 20, 1);     // e_version
	put_be32(header + 32, 0x100); // e_shoff
	put_be16(header + 40, 52);    // e_ehsize
	put_be16(header + 46, 40);    // e_shentsize
	put_be16(header + 48, 3);     // e_shnum
	put_be16(header + 50, 1);     // e_shstrndx

	static const uint8_t names[] = {
		0, '.', 's', 'h', 's', 't', 'r', 't', 'a', 'b', 0,
		'.', 'c', 'o', 'm', 'm', 'e', 'n', 't', 0
	};
	uint8_t sections[3 * 40] = {};
	put_be32(sections + 40, 1);                 // .shstrtab name
	put_be32(sections + 44, 3);                 // SHT_STRTAB
	put_be32(sections + 56, 0x80);              // sh_offset
	put_be32(sections + 60, sizeof(names));     // sh_size
	put_be32(sections + 72, 1);                 // sh_addralign
	put_be32(sections + 80, 11);                // .comment name
	put_be32(sections + 84, 1);                 // SHT_PROGBITS
	put_be32(sections + 96, comment_offset);    // fuzz-controlled sh_offset
	put_be32(sections + 100, comment_size);     // fuzz-controlled sh_size
	put_be32(sections + 112, 1);                // sh_addralign

	RCore *r = r_core_new();
	if (!r) {
		return 0;
	}

	r_core_cmdf(r, "o malloc://%d", static_cast<int>(0x200 + size));
	// Preserve the reference harness's direct, unencoded write of the seed.
	// Also place those same bytes verbatim where .comment normally begins.
	r_io_write_at(r->io, 0, data, size);
	r_io_write_at(r->io, 0x200, data, size);
	r_io_write_at(r->io, 0, header, sizeof(header));
	r_io_write_at(r->io, 0x80, names, sizeof(names));
	r_io_write_at(r->io, 0x100, sections, sizeof(sections));

	r_core_cmd0(r, "oba 0");
	r_core_cmd0(r, "ia");
	r_core_free(r);
	return 0;
}