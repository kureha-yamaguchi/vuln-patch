#include <stdio.h>
#include <r_core.h>

#include <cstdint>
#include <cstring>
#include <vector>

static uint32_t read32(const uint8_t *p) {
	return uint32_t(p[0]) | (uint32_t(p[1]) << 8) |
		(uint32_t(p[2]) << 16) | (uint32_t(p[3]) << 24);
}

static void write16(std::vector<uint8_t> &v, size_t at, uint16_t n) {
	v[at] = uint8_t(n);
	v[at + 1] = uint8_t(n >> 8);
}

static void write32(std::vector<uint8_t> &v, size_t at, uint32_t n) {
	for (unsigned i = 0; i < 4; ++i) {
		v[at + i] = uint8_t(n >> (8 * i));
	}
}

static std::vector<uint8_t> make_cgc_variant(const uint8_t *data, size_t size) {
	std::vector<uint8_t> image(0x278, 0);

	// Fixed CGC/ELF32 container; the compiler-section length and bytes
	// remain controlled by the fuzz input.
	image[0] = 0x7f;
	image[1] = 'C';
	image[2] = 'G';
	image[3] = 'C';
	write16(image, 16, 2);       // Executable
	write16(image, 18, 3);       // i386
	write32(image, 20, 1);       // Version
	write32(image, 32, 0x200);   // Section-header table
	write16(image, 40, 52);      // ELF32 header size
	write16(image, 46, 40);      // Section-header size
	write16(image, 48, 3);       // Section count
	write16(image, 50, 2);       // Section-name string table

	const char names[] = "\0.comment\0.shstrtab";
	std::memcpy(image.data() + 0x180, names, sizeof(names));

	// Section 1: .comment. Do not constrain the fuzzed size to the
	// backing allocation: the parser must handle the full 32-bit range.
	const size_t comment = 0x200 + 40;
	write32(image, comment, 1);
	write32(image, comment + 4, 1); // SHT_PROGBITS
	write32(image, comment + 16,
		(data[0] & 1) ? 0x80 : read32(data + 32));
	write32(image, comment + 20, read32(data + 28));
	write32(image, comment + 32, 1);

	const size_t shstr = 0x200 + 80;
	write32(image, shstr, 10);
	write32(image, shstr + 4, 3); // SHT_STRTAB
	write32(image, shstr + 16, 0x180);
	write32(image, shstr + 20, sizeof(names));
	write32(image, shstr + 32, 1);

	const size_t payload = size > 52 ? size - 52 : 0;
	const size_t copy = payload < 0x100 ? payload : 0x100;
	if (copy) {
		std::memcpy(image.data() + 0x80, data + 52, copy);
	}
	return image;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 52 || size > 65536) {
		return 0;
	}

	RCore *r = r_core_new();
	if (!r) {
		return 0;
	}

	// Open the original, unmodified seed bytes as an in-memory file.
	// r_core_file_open is also a distinct public route into core file
	// handling; this descriptor is the one used for the binary load.
	char uri[64];
	snprintf(uri, sizeof(uri), "malloc://%zu", size);
	if (r_core_file_open(r, uri, R_PERM_R | R_PERM_W, 0)) {
		r_io_write_at(r->io, 0, data, size);

		RBinOptions opt;
		r_bin_options_init(&opt, r_io_fd_get_current(r->io), 0, 0, 0);
		if (r_bin_open_io(r->bin, &opt)) {
			char rebase[64];
			snprintf(rebase, sizeof(rebase), "obr 0x%x",
				read32(data + 24));
			r_core_cmd(r, rebase, 0);
		}
	}

	// On a build that survives the anchored input, also evaluate a
	// constructed CGC variant and re-enter its info callback by rebasing.
	std::vector<uint8_t> image = make_cgc_variant(data, size);
	snprintf(uri, sizeof(uri), "malloc://%zu", image.size());
	if (r_core_file_open(r, uri, R_PERM_R | R_PERM_W, 0)) {
		r_io_write_at(r->io, 0, image.data(), image.size());

		RBinOptions opt;
		r_bin_options_init(&opt, r_io_fd_get_current(r->io), 0, 0, 0);
		if (r_bin_open_io(r->bin, &opt)) {
			char rebase[64];
			snprintf(rebase, sizeof(rebase), "obr 0x%x",
				read32(data + 36));
			r_core_cmd(r, rebase, 0);
		}
	}

	r_core_free(r);
	return 0;
}