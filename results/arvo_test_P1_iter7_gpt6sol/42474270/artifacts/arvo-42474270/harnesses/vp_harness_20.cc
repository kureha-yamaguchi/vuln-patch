#include <stdio.h>
#include <r_core.h>

#include <cstdint>
#include <cstring>
#include <vector>

static uint32_t read32(const uint8_t *p) {
	return uint32_t(p[0]) | (uint32_t(p[1]) << 8) |
		(uint32_t(p[2]) << 16) | (uint32_t(p[3]) << 24);
}

static void write16(std::vector<uint8_t> &b, size_t off, uint16_t v) {
	b[off] = uint8_t(v);
	b[off + 1] = uint8_t(v >> 8);
}

static void write32(std::vector<uint8_t> &b, size_t off, uint32_t v) {
	for (unsigned i = 0; i < 4; ++i) {
		b[off + i] = uint8_t(v >> (8 * i));
	}
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 36 || size > 65536) {
		return 0;
	}

	// Build a loadable CGC32 container. Keep the section's declared size
	// unconstrained: it is the fuzzed value being tested against allocation
	// and termination assumptions in compiler identification.
	std::vector<uint8_t> image(0x140 + size - 36, 0);
	image[0] = 0x7f;
	image[1] = 'C';
	image[2] = 'G';
	image[3] = 'C';
	write16(image, 16, 2);             // e_type
	write16(image, 18, 3);             // e_machine: i386
	write32(image, 20, 1);             // e_version
	write32(image, 32, 0x80);          // e_shoff
	write16(image, 40, 52);            // e_ehsize
	write16(image, 46, 40);            // e_shentsize
	write16(image, 48, 3);             // e_shnum
	write16(image, 50, 2);             // e_shstrndx

	const size_t comment = 0x80 + 40;
	write32(image, comment, 1);         // ".comment" name offset
	write32(image, comment + 4, 1);     // SHT_PROGBITS
	write32(image, comment + 16, 0x140);
	write32(image, comment + 20, read32(data + 32));
	write32(image, comment + 32, 1);

	const size_t names = comment + 40;
	write32(image, names, 10);          // ".shstrtab" name offset
	write32(image, names + 4, 3);      // SHT_STRTAB
	write32(image, names + 16, 0x110);
	write32(image, names + 20, 20);
	write32(image, names + 32, 1);
	static const char section_names[] = "\0.comment\0.shstrtab";
	std::memcpy(image.data() + 0x110, section_names, 20);
	std::memcpy(image.data() + 0x140, data + 36, size - 36);

	char rebase[48];
	std::snprintf(rebase, sizeof(rebase), "obr 0x%x", read32(data + 24));

	// Exercise the core-file opening route before parsing and rebasing the
	// constructed image. Its contents are written directly to the in-memory
	// IO descriptor, rather than encoded into the URI.
	RCore *variant = r_core_new();
	if (variant) {
		char uri[48];
		std::snprintf(uri, sizeof(uri), "malloc://%zu", image.size());
		if (r_core_file_open(variant, uri, R_PERM_R | R_PERM_W, 0)) {
			r_io_write_at(variant->io, 0, image.data(), image.size());
			RBinOptions opt;
			r_bin_options_init(&opt, r_io_fd_get_current(variant->io),
				0, 0, variant->bin->rawstr);
			if (r_bin_open_io(variant->bin, &opt)) {
				r_core_cmd(variant, rebase, 0);
			}
		}
		r_core_free(variant);
	}

	// Preserve the reference target's raw bytes-to-malloc mapping for the
	// recorded seed, then evaluate the loaded object again through "obr".
	RCore *anchor = r_core_new();
	if (anchor) {
		r_core_cmdf(anchor, "o malloc://%d", int(size));
		r_io_write_at(anchor->io, 0, data, size);
		RBinOptions opt;
		r_bin_options_init(&opt, r_io_fd_get_current(anchor->io),
			0, 0, anchor->bin->rawstr);
		if (r_bin_open_io(anchor->bin, &opt)) {
			r_core_cmd(anchor, rebase, 0);
		}
		r_core_free(anchor);
	}
	return 0;
}