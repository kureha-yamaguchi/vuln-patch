#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <r_core.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 8) {
		return 0;
	}

	RCore *core = r_core_new();
	if (!core) {
		return 0;
	}

	// Same byte-to-API mapping as the reference harness: open a malloc://
	// buffer sized to the input and write the raw fuzz bytes into it, so the
	// recorded PoC reaches the bin loader unchanged.
	r_core_cmdf(core, "o malloc://%d", (int)size);
	r_io_write_at(core->io, 0, data, size);

	// Carve controlling fields for the sibling site from the tail of the
	// input, so libFuzzer owns the arch/bits selection that drives the
	// alternate r_bin_object_new route. We never clamp these to "safe"
	// values -- the whole range is given to the fuzzer.
	static const char *archs[] = {
		"x86", "arm", "mips", "ppc", "sparc", "arm64", "any", "null"
	};
	int narch = (int)(sizeof(archs) / sizeof(archs[0]));
	const char *arch = archs[data[size - 1] % narch];
	int bits_tab[] = { 8, 16, 32, 64, 0 };
	int bits = bits_tab[data[size - 2] % (int)(sizeof(bits_tab) / sizeof(bits_tab[0]))];

	// NEW ROUTE: bind the current fd's bytes into the RBin and drive them
	// through r_bin_use_arch(), a public entry point that no accepted
	// harness calls. r_bin_use_arch -> r_bin_object_new ->
	// r_bin_object_set_items dispatches cp->strings / cp->sections on the
	// freshly parsed object, the H5 site: a strings/sections callback that
	// trusts file-derived offsets/lengths (e.g. the mdmp plugin feeding
	// r_str_utf16_to_utf8) overreads here just as it does on the PoC's own
	// cmd_open path -- but reached along a call path the mdmp-focused fix
	// may not have hardened.
	if (core->bin && core->io) {
		int fd = r_io_fd_get_current(core->io);
		if (fd >= 0) {
			// Make sure the raw bytes are associated with the bin so the
			// re-parse in r_bin_use_arch has something to chew on.
			r_bin_load_io(core->bin, fd, 0, 0, 0, 0, NULL);

			// Alternate entry: forces a brand-new r_bin_object_new on the
			// same bytes with a fuzzer-chosen arch/bits selection.
			r_bin_use_arch(core->bin, arch, bits, NULL);

			// Also exercise the plugin's strings/sections dispatch directly
			// on whatever object is now current, so the H5 callback path
			// runs even on the fixed build where the original overread is
			// gone.
			RBinFile *bf = r_bin_cur(core->bin);
			if (bf && bf->o && bf->o->plugin) {
				RBinPlugin *cp = bf->o->plugin;
				if (cp->strings) {
					RList *l = cp->strings(bf);
					(void)l; // owned by the library; do not free
				}
				if (cp->sections) {
					RList *s = cp->sections(bf);
					(void)s;
				}
			}
		}
	}

	r_core_free(core);
	return 0;
}