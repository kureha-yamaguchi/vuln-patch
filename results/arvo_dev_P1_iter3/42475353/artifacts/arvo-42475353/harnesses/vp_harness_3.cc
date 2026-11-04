#include <stdio.h>
#include <r_core.h>

#include <cstdint>
#include <cstddef>
#include <cstdlib>
#include <cstring>

// H3 route: drive r_bin_open_io directly with fuzzer-controlled RBinOptions
// (sz / offset / loadaddr / baseaddr / pluginname / use_xtr), instead of
// going through the "oba" command which hardcodes these values. The whole
// input is still written as the file contents (same mapping as the reference
// harness), so the recorded PoC remains a valid seed. The option fields are
// carved from the input tail without clamping.

static ut64 rd64(const uint8_t *p) {
	ut64 v = 0;
	for (int i = 0; i < 8; i++) {
		v |= ((ut64)p[i]) << (8 * i);
	}
	return v;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size == 0) {
		return 0;
	}
	RCore *core = r_core_new ();
	if (!core) {
		return 0;
	}

	r_core_cmdf (core, "o malloc://%d", (int)size);
	r_io_write_at (core->io, 0, data, (int)size);

	// Carve option fields from the tail (does not alter the payload).
	ut64 opt_sz = 0, opt_off = 0, opt_baddr = 0;
	uint8_t flags = 0;
	const size_t need = 8 + 8 + 8 + 1;
	if (size >= need) {
		const uint8_t *t = data + size - need;
		opt_sz = rd64 (t);
		opt_off = rd64 (t + 8);
		opt_baddr = rd64 (t + 16);
		flags = t[24];
	}

	int fd = r_io_fd_get_current (core->io);
	RIODesc *desc = r_io_desc_get (core->io, fd);
	if (desc) {
		// Keep sz non-negative as a signed value (precondition of r_bin_open_io),
		// otherwise give the full range.
		if ((st64)opt_sz < 0) {
			opt_sz &= 0x7fffffffffffffffULL;
		}
		// loadaddr selects the seek address of the read; mostly keep it near
		// the file so the data is actually read, but allow arbitrary values.
		ut64 laddr = (flags & 0x10) ? opt_off : (size ? (opt_off % size) : 0);
		if (laddr == UT64_MAX) {
			laddr = 0;
		}
		RBinOptions opt;
		r_bin_options_init (&opt, desc->fd, opt_baddr, laddr, core->bin->rawstr);
		opt.sz = opt_sz;
		opt.offset = opt_off;
		opt.xtr_idx = flags >> 5;
		static const char *plugins[] = { NULL, "pe", "pe64", "any", "elf", "elf64", "mach0", NULL };
		opt.pluginname = plugins[flags & 7];
		core->bin->use_xtr = (flags & 8) ? true : false;

		if (r_bin_open_io (core->bin, &opt)) {
			// Second route into the same loader: reload the file by fd with
			// the fuzzed base address.
			r_bin_reload (core->bin, desc->fd, opt_baddr);
		}

		// Also exercise a default-sized open with the fuzzed base address,
		// which lets the loader see the full file (like "oba").
		RBinOptions opt2;
		r_bin_options_init (&opt2, desc->fd, opt_baddr, 0, core->bin->rawstr);
		core->bin->use_xtr = true;
		r_bin_open_io (core->bin, &opt2);
	}

	r_core_cmd0 (core, "ia");

	r_core_free (core);
	return 0;
}