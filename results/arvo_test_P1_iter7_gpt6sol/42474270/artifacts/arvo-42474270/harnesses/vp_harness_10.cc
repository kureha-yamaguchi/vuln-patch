#include <stdio.h>
#include <r_core.h>

#include <cstring>
#include <vector>

static void put16(std::vector<uint8_t> &buf, size_t off, uint16_t value) {
	buf[off] = static_cast<uint8_t>(value >> 8);
	buf[off + 1] = static_cast<uint8_t>(value);
}

static void put32(std::vector<uint8_t> &buf, size_t off, uint32_t value) {
	buf[off] = static_cast<uint8_t>(value >> 24);
	buf[off + 1] = static_cast<uint8_t>(value >> 16);
	buf[off + 2] = static_cast<uint8_t>(value >> 8);
	buf[off + 3] = static_cast<uint8_t>(value);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 22 || size > 65536) {
		return 0;
	}

	// A complete big-endian ELF32 container. The section name indices,
	// comment offset, declared comment size, and comment contents vary.
	const size_t comment_off = 0x140 + data[21];
	const uint32_t comment_size =
		(uint32_t(data[8]) << 24) | (uint32_t(data[9]) << 16) |
		(uint32_t(data[16]) << 8) | uint32_t(data[17]);
	std::vector<uint8_t> elf(comment_off + size + 1, 0);

	elf[0] = 0x7f;
	elf[1] = 'E';
	elf[2] = 'L';
	elf[3] = 'F';
	elf[4] = 1;  // ELF32
	elf[5] = 2;  // Big-endian
	elf[6] = 1;  // ELF version
	put16(elf, 16, 2);
	put16(elf, 18, 3);
	put32(elf, 20, 1);
	put32(elf, 32, 0x80);  // Section-header table
	put16(elf, 40, 52);
	put16(elf, 42, 32);
	put16(elf, 46, 40);
	put16(elf, 48, 3);
	put16(elf, 50, 1);

	// Section zero is null. Section one is .shstrtab.
	put32(elf, 0x80 + 40, 1u + data[13]);
	put32(elf, 0x80 + 44, 3);       // SHT_STRTAB
	put32(elf, 0x80 + 56, 0x100);
	put32(elf, 0x80 + 60, 20);
	put32(elf, 0x80 + 72, 1);

	// Section two is .comment.
	put32(elf, 0x80 + 80, 11u + data[12]);
	put32(elf, 0x80 + 84, 1);      // SHT_PROGBITS
	put32(elf, 0x80 + 96, static_cast<uint32_t>(comment_off));
	put32(elf, 0x80 + 100, comment_size);
	put32(elf, 0x80 + 112, 1);

	static const char names[] = "\0.shstrtab\0.comment";
	std::memcpy(elf.data() + 0x100, names, sizeof(names));
	std::memcpy(elf.data() + comment_off, data, size);

	// Exercise the distinct core binary-load entry point on the constructed
	// ELF before the original PoC-shaped input reaches its anchored call.
	RCore *core = r_core_new();
	if (core) {
		r_core_cmdf(core, "o malloc://%d", static_cast<int>(elf.size()));
		const int fd = r_io_fd_get_current(core->io);
		if (fd >= 0) {
			r_io_write_at(core->io, 0, elf.data(), elf.size());
			r_core_bin_load(core, NULL, 0);

			RBinOptions opt;
			r_bin_options_init(&opt, fd, 0, 0, 0);
			r_bin_open_io(core->bin, &opt);
			r_core_cmd0(core, "ia");
		}
		r_core_free(core);
	}

	// Preserve the reference harness's unmodified bytes-to-IO mapping.
	core = r_core_new();
	if (core) {
		r_core_cmdf(core, "o malloc://%d", static_cast<int>(size));
		r_io_write_at(core->io, 0, data, size);
		r_core_cmd0(core, "oba 0");
		r_core_cmd0(core, "ia");
		r_core_free(core);
	}
	return 0;
}