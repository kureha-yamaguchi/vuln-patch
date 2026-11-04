#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <r_core.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size == 0 || size > (16 * 1024 * 1024)) {
		return 0;
	}

	RCore *core = r_core_new();
	if (!core) {
		return 0;
	}

	// Anchor: same bytes-to-API mapping as the reference harness.
	// Create a malloc:// backing of the right size and write the raw PoC bytes.
	r_core_cmdf(core, "o malloc://%d", (int)size);
	r_io_write_at(core->io, 0, data, size);

	// Get the currently open fd and its descriptor (the malloc:// one).
	int fd = r_io_fd_get_current(core->io);
	RIODesc *desc = r_io_desc_get(core->io, fd);

	if (desc && core->bin && core->bin->iob.io) {
		// NEW ROUTE: drive the ELF bin parse through the direct r_bin API,
		// not through the "oba"/cmd_open command path the other harnesses use.
		// r_bin_open_io -> r_bin_file_new_from_bytes -> r_bin_object_new
		//   -> r_bin_object_set_items -> info -> Elf32_r_bin_elf_compiler

		// 1) r_bin_open_io via a freshly-built RBinOptions (sibling of cmd_open_bin).
		RBinOptions opt;
		r_bin_options_init(&opt, desc->fd, 0, 0, core->bin->rawstr);
		r_bin_open_io(core->bin, &opt);

		// 2) r_bin_reload: a public entry point no accepted harness exercises,
		//    re-runs the whole object-build pipeline on the same fd/bytes,
		//    taking a different route into r_bin_open_io and then into the
		//    ELF info() / compiler-string region.
		r_bin_reload(core->bin, desc->fd, 0);

		// 3) r_bin_open: another uncovered public entry that routes through
		//    r_bin_open_io on a URI-opened descriptor over the same bytes.
		RBinOptions opt2;
		r_bin_options_init(&opt2, desc->fd, 0, 0, core->bin->rawstr);
		r_bin_open(core->bin, desc->uri ? desc->uri : "malloc://", &opt2);

		// Oracle: after the bin object is built, if an RBinInfo was produced
		// its lang/compiler-derived fields must be internally consistent.
		// The compiler string is parsed from a fixed ELF section slot; a
		// well-formed object either has a NULL info or a non-NULL plugin.
		RBinFile *bf = r_bin_cur(core->bin);
		if (bf && bf->o) {
			RBinObject *o = bf->o;
			if (o->info && !o->plugin) {
				fprintf(stderr, "[oracle:bin_info_no_plugin] RBinInfo present but RBinObject has no plugin\n");
				std::abort();
			}
		}
	}

	r_core_free(core);
	return 0;
}