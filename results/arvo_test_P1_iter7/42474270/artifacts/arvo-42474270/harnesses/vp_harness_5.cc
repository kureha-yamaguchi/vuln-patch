#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <r_core.h>

// One-time library handle. r_core brings up io/bin bound together.
static RCore *g_core = NULL;

static void ensure_init() {
	if (!g_core) {
		g_core = r_core_new();
	}
}

// Build a minimal-ish ELF32 header skeleton that passes the elf plugin's
// check_bytes, and splice fuzz-controlled bytes into the section-header
// table fields that govern the .comment section extent (sh_offset/sh_size)
// as well as e_shoff / e_shnum. Then hand the whole blob to the library.
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	ensure_init();
	if (!g_core) {
		return 0;
	}

	// We need at least some bytes to carve control fields from.
	if (size < 64) {
		return 0;
	}

	// Compose the buffer we will feed to the bin layer. We start from an
	// ELF32 header template so the elf plugin claims the bytes, then we
	// overlay the fuzz payload. Keeping the fuzz bytes as the bulk of the
	// buffer preserves the PoC->bytes mapping (the recorded PoC is itself a
	// whole ELF, so a mutated PoC flows straight through as the payload).
	size_t total = size;
	uint8_t *buf = (uint8_t *)malloc(total ? total : 1);
	if (!buf) {
		return 0;
	}
	memcpy(buf, data, total);

	// Force the leading bytes to make the ELF32 plugin take the branch:
	//   e_ident: 0x7f 'E' 'L' 'F', EI_CLASS=ELFCLASS32(1), EI_DATA=ELFDATA2LSB(1)
	// This seeds the fuzzer "inside the right dialect" while leaving the
	// section-header controlling fields open for mutation below.
	if (total >= 20) {
		buf[0] = 0x7f;
		buf[1] = 'E';
		buf[2] = 'L';
		buf[3] = 'F';
		buf[4] = 1; // ELFCLASS32
		buf[5] = 1; // ELFDATA2LSB
		buf[6] = 1; // EV_CURRENT
		// e_type = ET_EXEC(2), e_machine = EM_386(3) at offsets 16..19
		buf[16] = 2; buf[17] = 0;
		buf[18] = 3; buf[19] = 0;
	}

	// Carve the "controlling" fields explicitly from the tail of the fuzz
	// input and splice them into the ELF32 header's section-header-table
	// descriptors: e_shoff (offset 32, 4 bytes LE) and e_shnum (offset 48,
	// 2 bytes LE). We give the fuzzer the full range for these — no clamp —
	// so it can drive section tables that point past the mapped buffer.
	if (total >= 52) {
		// Take 6 bytes from the end as control: 4 -> e_shoff, 2 -> e_shnum.
		const uint8_t *ctl = data + (size - 6);
		uint32_t e_shoff = (uint32_t)ctl[0] |
		                   ((uint32_t)ctl[1] << 8) |
		                   ((uint32_t)ctl[2] << 16) |
		                   ((uint32_t)ctl[3] << 24);
		uint16_t e_shnum = (uint16_t)ctl[4] | ((uint16_t)ctl[5] << 8);

		// e_shoff at byte 32
		buf[32] = (uint8_t)(e_shoff & 0xff);
		buf[33] = (uint8_t)((e_shoff >> 8) & 0xff);
		buf[34] = (uint8_t)((e_shoff >> 16) & 0xff);
		buf[35] = (uint8_t)((e_shoff >> 24) & 0xff);
		// e_shentsize at byte 46 (ELF32 section header entry size = 40)
		buf[46] = 40; buf[47] = 0;
		// e_shnum at byte 48
		buf[48] = (uint8_t)(e_shnum & 0xff);
		buf[49] = (uint8_t)((e_shnum >> 8) & 0xff);
		// e_shstrndx at byte 50 — leave fuzzable-ish but keep small
		// so the string table lookup for the .comment name proceeds.
	}

	// NEW ROUTE: open an in-memory fd ourselves via r_io_open_nomap (not the
	// "oba 0" cmd path the accepted harnesses use), write the crafted ELF,
	// then drive the bin layer with the public r_bin_open / r_bin_reload
	// entry points so r_bin_open_io -> r_bin_file_new_from_bytes ->
	// r_bin_object_new -> r_bin_object_set_items -> cp->info runs on a
	// buffer whose size is never cross-checked against section extents.
	char uri[64];
	snprintf(uri, sizeof(uri), "malloc://%zu", total);

	RIODesc *desc = r_io_open_nomap(g_core->io, uri, R_PERM_RW, 0644);
	if (!desc) {
		free(buf);
		return 0;
	}
	int fd = desc->fd;

	// Make the fd current and seed its contents.
	r_io_use_fd(g_core->io, fd);
	r_io_write_at(g_core->io, 0, buf, total);

	// Public bin entry point #1: r_bin_open with options pointing at our fd.
	// r_bin_options_init + r_bin_open -> r_bin_open_io is a route no accepted
	// harness takes (they go through r_core_cmd0("oba 0")).
	RBinOptions opt;
	r_bin_options_init(&opt, fd, 0, 0, g_core->bin->rawstr);
	// Exercise the io-based open directly.
	r_bin_open_io(g_core->bin, &opt);

	// Public bin entry point #2: r_bin_reload re-parses the same fd through
	// r_bin_open_io again, exercising re-entrant object creation on the same
	// crafted buffer (a different call order into the same region).
	r_bin_reload(g_core->bin, fd, 0);

	// Release the descriptor we created (library did not take ownership of
	// our local `buf`; it copies into its own buffer during open).
	r_io_desc_close(desc);
	free(buf);
	return 0;
}