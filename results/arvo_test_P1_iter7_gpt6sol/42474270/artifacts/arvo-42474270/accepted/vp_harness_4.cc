#include <stdio.h>
#include <r_core.h>

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>

static void put16(std::vector<uint8_t> &b, size_t off, uint16_t v) {
	b[off] = static_cast<uint8_t>(v);
	b[off + 1] = static_cast<uint8_t>(v >> 8);
}

static void put32(std::vector<uint8_t> &b, size_t off, uint32_t v) {
	for (unsigned i = 0; i < 4; ++i) {
		b[off + i] = static_cast<uint8_t>(v >> (8 * i));
	}
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 8 || size > 32768) {
		return 0;
	}

	const uint8_t *bytes = data;
	size_t length = size;
	std::vector<uint8_t> built;

	const bool is_cgc =
		size >= 52 && data[0] == 0x7f && data[1] == 'C' &&
		data[2] == 'G' && data[3] == 'C';

	if (!is_cgc) {
		// Keep the PoC byte-for-byte when it is CGC. For other mutations,
		// supply a small CGC with a .comment section, while leaving its
		// declared section size and contents under fuzzer control.
		built.resize(0x200 + size - 8, 0);
		built[0] = 0x7f;
		built[1] = 'C';
		built[2] = 'G';
		built[3] = 'C';
		put16(built, 0x10, 2);       // ET_EXEC
		put16(built, 0x12, 3);       // EM_386
		put32(built, 0x14, 1);       // ELF version
		put32(built, 0x20, 0x100);   // Section-header table
		put16(built, 0x28, 0x34);    // ELF32 header size
		put16(built, 0x2e, 0x28);    // ELF32 section-header size
		put16(built, 0x30, 3);       // Section count
		put16(built, 0x32, 1);       // String-table section index

		static const char names[] = "\0.shstrtab\0.comment";
		std::memcpy(built.data() + 0x80, names, sizeof(names));

		// Section 1: section-name string table.
		put32(built, 0x128, 1);
		put32(built, 0x12c, 3);
		put32(built, 0x138, 0x80);
		put32(built, 0x13c, sizeof(names));
		put32(built, 0x148, 1);

		// Section 2: compiler-identification text. Do not bound the
		// fuzzed declared length to the available payload.
		put32(built, 0x150, 11);
		put32(built, 0x154, 1);
		put32(built, 0x160, 0x200);
		const uint32_t declared_size =
			uint32_t(data[0]) | (uint32_t(data[1]) << 8) |
			(uint32_t(data[2]) << 16) | (uint32_t(data[3]) << 24);
		put32(built, 0x164, declared_size);
		put32(built, 0x170, 1);
		std::memcpy(built.data() + 0x200, data + 8, size - 8);

		bytes = built.data();
		length = built.size();
	}

	uint64_t rebase = 0;
	for (size_t i = size - 8; i < size; ++i) {
		rebase = (rebase << 8) | data[i];
	}

	RCore *core = r_core_new();
	if (!core) {
		return 0;
	}

	// The CGC PoC reaches the loader with precisely the original bytes
	// and length, as in the reference target.
	r_core_cmdf(core, "o malloc://%d", static_cast<int>(length));
	r_io_write_at(core->io, 0, bytes, length);

	const int fd = r_io_fd_get_current(core->io);
	if (fd >= 0) {
		RBinOptions opt;
		r_bin_options_init(&opt, fd, 0, 0, 0);
		if (r_bin_open_io(core->bin, &opt)) {
			char command[64];
			std::snprintf(command, sizeof(command), "obr 0x%llx",
				static_cast<unsigned long long>(rebase));
			r_core_cmd(core, command, 0);
		}
	}

	r_core_free(core);
	return 0;
}