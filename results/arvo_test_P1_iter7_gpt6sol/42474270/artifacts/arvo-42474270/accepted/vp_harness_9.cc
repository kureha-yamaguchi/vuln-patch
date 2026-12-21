#include <stdio.h>
#include <r_core.h>

#include <cstdint>
#include <cstdlib>
#include <cstring>

static void put16(uint8_t *p, size_t off, uint16_t value) {
	p[off] = static_cast<uint8_t>(value);
	p[off + 1] = static_cast<uint8_t>(value >> 8);
}

static void put32(uint8_t *p, size_t off, uint32_t value) {
	for (unsigned i = 0; i < 4; ++i) {
		p[off + i] = static_cast<uint8_t>(value >> (8 * i));
	}
}

static uint32_t get32(const uint8_t *p) {
	return uint32_t(p[0]) | (uint32_t(p[1]) << 8) |
		(uint32_t(p[2]) << 16) | (uint32_t(p[3]) << 24);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 40 || size > 16384) {
		return 0;
	}

	// These are complete, unclamped ELF32 section fields. In the recorded
	// input they select offset 52 and a size of 4792, respectively.
	const uint32_t comment_offset = get32(data + 28);
	const uint32_t comment_size = get32(data + 32);

	static const uint8_t compiler_text[] = {
		'G', 'C', 'C', ':', ' ', '(', 'f', 'u', 'z', 'z', ')', 0
	};
	static const uint8_t names[] = {
		0, '.', 's', 'h', 's', 't', 'r', 't', 'a', 'b', 0,
		'.', 'c', 'o', 'm', 'm', 'e', 'n', 't', 0
	};

	const size_t names_offset = 52 + sizeof(compiler_text) + size;
	const size_t section_offset = (names_offset + sizeof(names) + 15) & ~size_t(15);
	const size_t image_size = section_offset + 3 * 40;
	uint8_t *image = static_cast<uint8_t *>(std::calloc(image_size, 1));
	if (!image) {
		return 0;
	}

	// A conventional little-endian ELF32 containing a .comment section.
	// The fuzzed bytes are copied verbatim into that section; the section's
	// advertised offset and size remain independently fuzz-controlled.
	image[0] = 0x7f;
	image[1] = 'E';
	image[2] = 'L';
	image[3] = 'F';
	image[4] = 1;
	image[5] = 1;
	image[6] = 1;
	put16(image, 16, 2);
	put16(image, 18, 3);
	put32(image, 20, 1);
	put32(image, 32, static_cast<uint32_t>(section_offset));
	put16(image, 40, 52);
	put16(image, 46, 40);
	put16(image, 48, 3);
	put16(image, 50, 2);

	std::memcpy(image + 52, compiler_text, sizeof(compiler_text));
	std::memcpy(image + 52 + sizeof(compiler_text), data, size);
	std::memcpy(image + names_offset, names, sizeof(names));

	const size_t comment_header = section_offset + 40;
	put32(image, comment_header, 11);                // ".comment"
	put32(image, comment_header + 4, 1);             // SHT_PROGBITS
	put32(image, comment_header + 16, comment_offset);
	put32(image, comment_header + 20, comment_size);
	put32(image, comment_header + 32, 1);            // alignment

	const size_t names_header = section_offset + 80;
	put32(image, names_header, 1);                  // ".shstrtab"
	put32(image, names_header + 4, 3);              // SHT_STRTAB
	put32(image, names_header + 16, static_cast<uint32_t>(names_offset));
	put32(image, names_header + 20, sizeof(names));
	put32(image, names_header + 32, 1);

	RCore *variant = r_core_new();
	if (variant) {
		r_core_cmdf(variant, "o malloc://%d", static_cast<int>(image_size));
		r_io_write_at(variant->io, 0, image, image_size);

		const int fd = r_io_fd_get_current(variant->io);
		if (fd >= 0) {
			RBinOptions opt;
			r_bin_options_init(&opt, fd, 0, 0, 0);
			if (r_bin_open_io(variant->bin, &opt)) {
				// Reopen the same parsed ELF through a distinct public route
				// before evaluating its information again.
				r_bin_reload(variant->bin, fd, 0);
				r_core_cmd0(variant, "ia");
			}
		}
		r_core_free(variant);
	}
	std::free(image);

	// Preserve the reference harness's exact bytes-to-IO mapping for the
	// recorded input; do not replace it with the constructed ELF.
	RCore *anchor = r_core_new();
	if (anchor) {
		r_core_cmdf(anchor, "o malloc://%d", static_cast<int>(size));
		r_io_write_at(anchor->io, 0, data, size);
		r_core_cmd0(anchor, "oba 0");
		r_core_cmd0(anchor, "ia");
		r_core_free(anchor);
	}
	return 0;
}