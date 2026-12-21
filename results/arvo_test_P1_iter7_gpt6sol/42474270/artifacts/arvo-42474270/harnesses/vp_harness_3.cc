#include <stdio.h>
#include <r_core.h>

#include <algorithm>
#include <cstring>
#include <vector>

static void put16(std::vector<ut8> &b, size_t off, ut16 value) {
	b[off] = static_cast<ut8>(value);
	b[off + 1] = static_cast<ut8>(value >> 8);
}

static void put32(std::vector<ut8> &b, size_t off, ut32 value) {
	for (int i = 0; i < 4; ++i) {
		b[off + i] = static_cast<ut8>(value >> (8 * i));
	}
}

static std::vector<ut8> make_cgc(const uint8_t *data, size_t size) {
	std::vector<ut8> b(0x400, 0);
	b[0] = 0x7f;
	b[1] = 'C';
	b[2] = 'G';
	b[3] = 'C';
	put16(b, 0x10, 2);
	put16(b, 0x12, 3);
	put32(b, 0x14, 1);
	put32(b, 0x20, 0x100); // Section-header table.
	put16(b, 0x28, 52);
	put16(b, 0x2e, 40);
	put16(b, 0x30, 3);
	put16(b, 0x32, 1);

	const char names[] = "\0.shstrtab\0.comment";
	std::memcpy(b.data() + 0x200, names, sizeof(names));

	const size_t strtab = 0x100 + 40;
	put32(b, strtab, 1);
	put32(b, strtab + 4, 3);
	put32(b, strtab + 16, 0x200);
	put32(b, strtab + 20, sizeof(names));
	put32(b, strtab + 32, 1);

	const size_t comment = 0x100 + 80;
	put32(b, comment, 11);
	put32(b, comment + 4, 1);
	put32(b, comment + 16, 0x240);
	// Exercise the entire one-byte size range without changing the valid
	// section-table layout. The unmodified input below exercises wider fields.
	put32(b, comment + 20, data[0]);
	put32(b, comment + 32, 1);

	std::memcpy(b.data() + 0x240, "GCC: ", 5);
	const size_t n = std::min(size - 52, static_cast<size_t>(224));
	std::memcpy(b.data() + 0x245, data + 52, n);
	return b;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 64 || size > 32768) {
		return 0;
	}

	const ut32 address = static_cast<ut32>(data[24]) |
		(static_cast<ut32>(data[25]) << 8) |
		(static_cast<ut32>(data[26]) << 16) |
		(static_cast<ut32>(data[27]) << 24);
	char rebase[48];
	snprintf(rebase, sizeof(rebase), "obr 0x%x", address);

	// Evaluate compiler information again after rebasing a constructed CGC
	// containing bytes from this input, before opening the original PoC.
	std::vector<ut8> constructed = make_cgc(data, size);
	RCore *first = r_core_new();
	if (first) {
		r_core_cmdf(first, "o malloc://%d", static_cast<int>(constructed.size()));
		r_io_write_at(first->io, 0, constructed.data(), constructed.size());
		RBinOptions opt;
		r_bin_options_init(&opt, r_io_fd_get_current(first->io), 0, 0, 0);
		opt.sz = constructed.size();
		if (r_bin_open_io(first->bin, &opt)) {
			r_core_cmd(first, rebase, 0);
		}
		r_core_free(first);
	}

	// Preserve the reference harness's byte-for-byte memory-file mapping.
	RCore *core = r_core_new();
	if (!core) {
		return 0;
	}
	r_core_cmdf(core, "o malloc://%d", static_cast<int>(size));
	r_io_write_at(core->io, 0, data, size);

	RBinOptions opt;
	r_bin_options_init(&opt, r_io_fd_get_current(core->io), 0, 0, 0);
	opt.sz = size;
	if (r_bin_open_io(core->bin, &opt)) {
		r_core_cmd(core, rebase, 0);
	}
	r_core_free(core);
	return 0;
}