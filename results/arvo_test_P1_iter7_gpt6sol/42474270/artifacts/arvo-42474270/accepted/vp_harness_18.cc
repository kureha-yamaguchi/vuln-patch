#include <stdio.h>
#include <r_core.h>

#include <cstring>
#include <vector>

static uint16_t read16(const uint8_t *p) {
	return static_cast<uint16_t>(p[0] | (p[1] << 8));
}

static void write16(std::vector<uint8_t> &b, size_t at, uint16_t value) {
	b[at] = static_cast<uint8_t>(value);
	b[at + 1] = static_cast<uint8_t>(value >> 8);
}

static void write32(std::vector<uint8_t> &b, size_t at, uint32_t value) {
	for (unsigned i = 0; i < 4; ++i) {
		b[at + i] = static_cast<uint8_t>(value >> (8 * i));
	}
}

static std::vector<uint8_t> make_elf32(const uint8_t *data, size_t size) {
	constexpr size_t shoff = 52;
	constexpr size_t shentsize = 40;
	constexpr size_t names_off = shoff + 3 * shentsize;
	constexpr size_t comment_off = 192;
	const uint8_t names[] = {
		0, '.', 's', 'h', 's', 't', 'r', 't', 'a', 'b', 0,
		'.', 'c', 'o', 'm', 'm', 'e', 'n', 't', 0
	};
	const uint8_t prefix[] = {'G', 'C', 'C', ':', ' '};

	std::vector<uint8_t> elf(comment_off + sizeof(prefix) + size + 1, 0);
	elf[0] = 0x7f;
	elf[1] = 'E';
	elf[2] = 'L';
	elf[3] = 'F';
	elf[4] = 1; // ELF32
	elf[5] = 1; // Little-endian
	elf[6] = 1; // ELF version
	write16(elf, 16, 1); // ET_REL
	write16(elf, 18, 3); // EM_386
	write32(elf, 20, 1);
	write32(elf, 32, shoff);
	write16(elf, 40, 52);
	write16(elf, 46, shentsize);
	write16(elf, 48, 3);
	write16(elf, 50, 1);

	const uint8_t selector = data[14];

	// Section 1: section-name string table.
	const size_t strtab = shoff + shentsize;
	write32(elf, strtab, 1);
	write32(elf, strtab + 4, 3); // SHT_STRTAB
	write32(elf, strtab + 16,
		(selector & 8) ? read16(data + 34) : names_off);
	write32(elf, strtab + 20,
		(selector & 16) ? read16(data + 42) : sizeof(names));
	write32(elf, strtab + 32, 1);

	// Section 2: .comment. The selectors leave the seed's layout valid,
	// while mutations expose the complete 16-bit field ranges without
	// restricting out-of-file offsets or sizes to safe values.
	const size_t comment = shoff + 2 * shentsize;
	write32(elf, comment,
		(selector & 4) ? read16(data + 40) : 11);
	write32(elf, comment + 4, 1); // SHT_PROGBITS
	write32(elf, comment + 16,
		(selector & 2) ? read16(data + 28) : comment_off);
	write32(elf, comment + 20,
		(selector & 1) ? read16(data + 32)
		               : static_cast<uint32_t>(sizeof(prefix) + size));
	write32(elf, comment + 32, 1);

	std::memcpy(elf.data() + names_off, names, sizeof(names));
	std::memcpy(elf.data() + comment_off, prefix, sizeof(prefix));
	std::memcpy(elf.data() + comment_off + sizeof(prefix), data, size);
	return elf;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 44 || size > 16384) {
		return 0;
	}

	// First exercise the same compiler-info path through an ordinary
	// little-endian ELF32, then consume its loaded binary via a separate
	// public binary-listing entry point.
	std::vector<uint8_t> elf = make_elf32(data, size);
	RCore *variant = r_core_new();
	if (variant) {
		r_core_cmdf(variant, "o malloc://%d", static_cast<int>(elf.size()));
		r_io_write_at(variant->io, 0, elf.data(), elf.size());
		const int fd = r_io_fd_get_current(variant->io);
		if (fd >= 0) {
			RBinOptions opt;
			r_bin_options_init(&opt, fd, 0, 0, 0);
			if (r_bin_open_io(variant->bin, &opt)) {
				r_core_bin_list(variant, 'j');
			}
		}
		r_core_free(variant);
	}

	// Preserve the reference target's byte-for-byte IO mapping for the
	// recorded CGC input; do not substitute the constructed ELF here.
	RCore *anchor = r_core_new();
	if (anchor) {
		r_core_cmdf(anchor, "o malloc://%d", static_cast<int>(size));
		r_io_write_at(anchor->io, 0, data, size);
		const int fd = r_io_fd_get_current(anchor->io);
		if (fd >= 0) {
			RBinOptions opt;
			r_bin_options_init(&opt, fd, 0, 0, 0);
			if (r_bin_open_io(anchor->bin, &opt)) {
				r_core_cmd0(anchor, "ia");
			}
		}
		r_core_free(anchor);
	}
	return 0;
}