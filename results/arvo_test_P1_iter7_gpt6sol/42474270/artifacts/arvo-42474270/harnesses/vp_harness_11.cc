#include <stdio.h>
#include <r_core.h>

#include <cstdint>
#include <cstring>
#include <vector>

static uint32_t read32(const uint8_t *p) {
	return uint32_t(p[0]) | (uint32_t(p[1]) << 8) |
		(uint32_t(p[2]) << 16) | (uint32_t(p[3]) << 24);
}

static uint64_t read64(const uint8_t *p) {
	return uint64_t(read32(p)) | (uint64_t(read32(p + 4)) << 32);
}

static void put16(std::vector<uint8_t> &v, size_t at, uint16_t n) {
	v[at] = uint8_t(n);
	v[at + 1] = uint8_t(n >> 8);
}

static void put32(std::vector<uint8_t> &v, size_t at, uint32_t n) {
	for (unsigned i = 0; i < 4; ++i) {
		v[at + i] = uint8_t(n >> (8 * i));
	}
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 64 || size > (1u << 20)) {
		return 0;
	}

	// First load an ELF32 container whose .comment section can be evaluated
	// again after rebasing. The separate .fuzz section carries every input
	// byte unchanged; the final load below also uses the input unchanged.
	std::vector<uint8_t> elf(0x500 + size, 0);
	elf[0] = 0x7f;
	elf[1] = 'E';
	elf[2] = 'L';
	elf[3] = 'F';
	elf[4] = 1; // ELF32
	elf[5] = 1; // little endian
	elf[6] = 1; // ELF version
	put16(elf, 16, 2);       // ET_EXEC
	put16(elf, 18, 3);       // i386
	put32(elf, 20, 1);
	put32(elf, 32, 0x400);   // section-header table
	put16(elf, 40, 52);
	put16(elf, 42, 32);
	put16(elf, 46, 40);
	put16(elf, 48, 4);
	put16(elf, 50, 1);

	const char names[] = "\0.shstrtab\0.comment\0.fuzz";
	std::memcpy(elf.data() + 0x80, names, sizeof(names));
	const char compiler[] = "GCC: (GNU) 12.2.0";
	std::memcpy(elf.data() + 0x100, compiler, sizeof(compiler));
	size_t text_size = size - 52;
	if (text_size > 64) {
		text_size = 64;
	}
	std::memcpy(elf.data() + 0x120, data + 52, text_size);
	std::memcpy(elf.data() + 0x500, data, size);

	// Section 1: fixed section-name string table.
	put32(elf, 0x428, 1);
	put32(elf, 0x42c, 3);
	put32(elf, 0x438, 0x80);
	put32(elf, 0x43c, 0x20);
	put32(elf, 0x450, 1);

	// Section 2: compiler text. Each metadata field spans the full
	// 32-bit fuzz range; the recorded seed's zero bytes give valid defaults.
	put32(elf, 0x450, 11u + read32(data + 36)); // sh_name
	put32(elf, 0x454, 1);                       // SHT_PROGBITS
	put32(elf, 0x460, 0x100u + read32(data + 12)); // sh_offset
	put32(elf, 0x464, 0x80u + read32(data + 8));   // sh_size
	put32(elf, 0x470, 1);

	// Section 3: the complete, unmodified fuzz input.
	put32(elf, 0x478, 20);
	put32(elf, 0x47c, 1);
	put32(elf, 0x488, 0x500);
	put32(elf, 0x48c, uint32_t(size));
	put32(elf, 0x498, 1);

	const uint64_t first_base = 0x1000u + read64(data + 4);
	const uint64_t second_base = 0x2000u + read64(data + 8);

	RCore *variant = r_core_new();
	if (variant) {
		r_core_cmdf(variant, "o malloc://%d", int(elf.size()));
		r_io_write_at(variant->io, 0, elf.data(), elf.size());

		int fd = r_io_fd_get_current(variant->io);
		if (fd >= 0) {
			RBinOptions opt;
			r_bin_options_init(&opt, fd, 0, 0, 0);
			if (r_bin_open_io(variant->bin, &opt)) {
				r_core_bin_rebase(variant, first_base);
				char command[64];
				snprintf(command, sizeof(command), "obr 0x%llx",
					static_cast<unsigned long long>(second_base));
				r_core_cmd(variant, command, 0);
			}
		}
		r_core_free(variant);
	}

	// Preserve the reference harness's raw bytes-to-API mapping for the PoC.
	RCore *raw = r_core_new();
	if (raw) {
		r_core_cmdf(raw, "o malloc://%d", int(size));
		r_io_write_at(raw->io, 0, data, size);
		r_core_cmd0(raw, "oba 0");

		char command[64];
		snprintf(command, sizeof(command), "obr 0x%llx",
			static_cast<unsigned long long>(first_base));
		r_core_cmd(raw, command, 0);
		r_core_cmd0(raw, "ia");
		r_core_free(raw);
	}
	return 0;
}