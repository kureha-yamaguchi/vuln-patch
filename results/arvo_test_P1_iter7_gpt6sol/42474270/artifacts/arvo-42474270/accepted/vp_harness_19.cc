#include <stdio.h>
#include <r_core.h>

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <vector>

static void put16(std::vector<uint8_t> &out, size_t offset, uint16_t value) {
	out[offset] = static_cast<uint8_t>(value >> 8);
	out[offset + 1] = static_cast<uint8_t>(value);
}

static void put32(std::vector<uint8_t> &out, size_t offset, uint32_t value) {
	out[offset] = static_cast<uint8_t>(value >> 24);
	out[offset + 1] = static_cast<uint8_t>(value >> 16);
	out[offset + 2] = static_cast<uint8_t>(value >> 8);
	out[offset + 3] = static_cast<uint8_t>(value);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 4 || size > 65536) {
		return 0;
	}

	// Keep both section fields' entire 16-bit input ranges. Materialize the
	// declared section so even the PoC seed supplies an in-bounds ELF section.
	const uint32_t comment_size =
		static_cast<uint32_t>(data[0]) | (static_cast<uint32_t>(data[1]) << 8);
	const uint32_t comment_offset = 0x100u +
		(static_cast<uint32_t>(data[2]) |
		 (static_cast<uint32_t>(data[3]) << 8));

	std::vector<uint8_t> elf(
		std::max<size_t>(0x100, static_cast<size_t>(comment_offset) + comment_size),
		0);

	// ELF32, big-endian, MIPS. Three section headers start at 0x40.
	elf[0] = 0x7f;
	elf[1] = 'E';
	elf[2] = 'L';
	elf[3] = 'F';
	elf[4] = 1;  // ELFCLASS32
	elf[5] = 2;  // ELFDATA2MSB
	elf[6] = 1;  // EV_CURRENT
	put16(elf, 16, 2);       // ET_EXEC
	put16(elf, 18, 8);       // EM_MIPS
	put32(elf, 20, 1);
	put32(elf, 32, 0x40);    // e_shoff
	put16(elf, 40, 52);      // e_ehsize
	put16(elf, 42, 32);      // e_phentsize
	put16(elf, 46, 40);      // e_shentsize
	put16(elf, 48, 3);       // e_shnum
	put16(elf, 50, 1);       // e_shstrndx

	// Section 0 is null. Section 1 is the string table at 0xc0.
	put32(elf, 0x68, 1);     // ".shstrtab"
	put32(elf, 0x6c, 3);     // SHT_STRTAB
	put32(elf, 0x78, 0xc0);
	put32(elf, 0x7c, 20);

	// Section 2 is .comment. Its offset, size, and contents vary with input.
	put32(elf, 0x90, 11);    // ".comment"
	put32(elf, 0x94, 1);     // SHT_PROGBITS
	put32(elf, 0xa0, comment_offset);
	put32(elf, 0xa4, comment_size);
	static const char names[] = "\0.shstrtab\0.comment";
	std::memcpy(elf.data() + 0xc0, names, 20);
	std::memcpy(elf.data() + comment_offset, data,
		    std::min<size_t>(size, comment_size));

	// Exercise the big-endian object through an IO descriptor and the binary
	// loader before replaying the seed through the reference harness's path.
	RCore *variant = r_core_new();
	if (variant) {
		char uri[64];
		snprintf(uri, sizeof(uri), "malloc://%zu", elf.size());
		RIODesc *desc = r_io_open(variant->io, uri, R_PERM_R | R_PERM_W, 0);
		if (desc && r_io_write_at(variant->io, 0, elf.data(), elf.size())) {
			RBinOptions opt;
			r_bin_options_init(&opt, desc->fd, 0, 0, 0);
			r_bin_open_io(variant->bin, &opt);  // Evaluates ELF binary info.
		}
		r_core_free(variant);
	}

	// Preserve the recorded PoC's unmodified bytes-to-API mapping.
	RCore *raw = r_core_new();
	if (raw) {
		r_core_cmdf(raw, "o malloc://%d", static_cast<int>(size));
		r_io_write_at(raw->io, 0, data, size);
		r_core_cmd0(raw, "oba 0");
		r_core_cmd0(raw, "ia");
		r_core_free(raw);
	}
	return 0;
}