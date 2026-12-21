#include <stdio.h>
#include <r_core.h>

#include <cstdint>
#include <cstring>
#include <vector>

static void put16be(std::vector<uint8_t> &buf, size_t at, uint16_t value) {
	buf[at] = static_cast<uint8_t>(value >> 8);
	buf[at + 1] = static_cast<uint8_t>(value);
}

static void put32be(std::vector<uint8_t> &buf, size_t at, uint32_t value) {
	buf[at] = static_cast<uint8_t>(value >> 24);
	buf[at + 1] = static_cast<uint8_t>(value >> 16);
	buf[at + 2] = static_cast<uint8_t>(value >> 8);
	buf[at + 3] = static_cast<uint8_t>(value);
}

static uint32_t get32le(const uint8_t *data) {
	return uint32_t(data[0]) |
		(uint32_t(data[1]) << 8) |
		(uint32_t(data[2]) << 16) |
		(uint32_t(data[3]) << 24);
}

static void load_and_request_info(const uint8_t *bytes, size_t size) {
	RCore *r = r_core_new();
	if (!r) {
		return;
	}
	r_core_cmdf(r, "o malloc://%d", static_cast<int>(size));
	r_io_write_at(r->io, 0, bytes, size);
	r_core_cmd0(r, "oba 0");
	r_core_cmd0(r, "ia");
	r_core_free(r);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	// Exercise the ELF32 big-endian parser before the unchanged PoC route.
	// The latter may crash immediately on the vulnerable build.
	if (size >= 12 && size <= 131072) {
		constexpr size_t shoff = 52;
		constexpr size_t shstr_offset = shoff + 3 * 40;
		constexpr size_t nominal_comment_offset = shstr_offset + 20;
		const char names[] = "\0.shstrtab\0.comment\0";

		// These switches are zero in the recorded CGC PoC. Mutations can
		// select the entire 32-bit range for either controlling ELF field.
		uint32_t comment_size = static_cast<uint32_t>(size + 1);
		if (data[4] & 1) {
			comment_size = get32le(data);
		} else if (data[4] & 2) {
			comment_size = data[7];
		}

		uint32_t comment_offset =
			static_cast<uint32_t>(nominal_comment_offset);
		if (data[5] & 2) {
			comment_offset = get32le(data + 8);
		} else if (data[5] & 1) {
			comment_offset += data[6];
		}

		// Accommodate the small offset variation without allocating based
		// on an untrusted 32-bit section-header offset.
		std::vector<uint8_t> elf(nominal_comment_offset + 256 + size + 1, 0);
		elf[0] = 0x7f;
		elf[1] = 'E';
		elf[2] = 'L';
		elf[3] = 'F';
		elf[4] = 1; // ELFCLASS32
		elf[5] = 2; // ELFDATA2MSB
		elf[6] = 1; // EV_CURRENT

		put16be(elf, 16, 1);  // ET_REL
		put16be(elf, 18, 8);  // EM_MIPS
		put32be(elf, 20, 1);  // EV_CURRENT
		put32be(elf, 32, static_cast<uint32_t>(shoff));
		put16be(elf, 40, 52);
		put16be(elf, 46, 40);
		put16be(elf, 48, 3);
		put16be(elf, 50, 1);

		const size_t shstr = shoff + 40;
		put32be(elf, shstr, 1);
		put32be(elf, shstr + 4, 3); // SHT_STRTAB
		put32be(elf, shstr + 16,
			static_cast<uint32_t>(shstr_offset));
		put32be(elf, shstr + 20, 20);
		put32be(elf, shstr + 32, 1);

		const size_t comment = shoff + 80;
		put32be(elf, comment, 11);
		put32be(elf, comment + 4, 1); // SHT_PROGBITS
		put32be(elf, comment + 16, comment_offset);
		put32be(elf, comment + 20, comment_size);
		put32be(elf, comment + 32, 1);

		std::memcpy(elf.data() + shstr_offset, names, 20);
		const size_t payload_offset =
			(comment_offset >= nominal_comment_offset &&
			 comment_offset <= nominal_comment_offset + 255)
				? comment_offset : nominal_comment_offset;
		std::memcpy(elf.data() + payload_offset, data, size);
		load_and_request_info(elf.data(), elf.size());
	}

	// Preserve the reference harness's exact bytes-to-API mapping. In
	// particular, the recorded PoC is neither split nor re-encoded.
	RCore *r = r_core_new();
	if (!r) {
		return 0;
	}
	r_core_cmdf(r, "o malloc://%d", static_cast<int>(size));
	r_io_write_at(r->io, 0, data, size);
	r_core_cmd0(r, "oba 0");
	r_core_cmd0(r, "ia");
	r_core_free(r);
	return 0;
}