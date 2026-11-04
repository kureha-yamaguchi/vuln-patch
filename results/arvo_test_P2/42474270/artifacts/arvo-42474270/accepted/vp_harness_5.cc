#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <r_core.h>

// Route: drive the fuzzed ELF bytes into the touched region
// (Elf_(r_bin_elf_compiler) via r_bin_object_set_items -> info) through the
// public RBin API r_bin_open() over a malloc:// IO file, instead of through
// the "oba"/cmd_open command path the reference harness uses.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 4 || size > (4 * 1024 * 1024)) {
		return 0;
	}

	RCore *core = r_core_new ();
	if (!core) {
		return 0;
	}

	// Create a malloc:// backing file of exactly 'size' bytes and fill it.
	char uri[128];
	snprintf (uri, sizeof (uri), "malloc://%zu", size);

	RIODesc *desc = r_io_open (core->io, uri, R_PERM_RW, 0644);
	if (!desc) {
		r_core_free (core);
		return 0;
	}
	r_io_write_at (core->io, 0, data, size);

	int fd = desc->fd;

	// Primary route: public r_bin_open() on this fd. This funnels the same
	// bytes through r_bin_open_io -> r_bin_file_new_from_bytes ->
	// r_bin_object_new -> r_bin_object_set_items -> info ->
	// Elf_(r_bin_elf_compiler) -- the anchored crash site -- but via a
	// different public entry point than the reference harness.
	RBinOptions opt;
	r_bin_options_init (&opt, fd, 0, 0, core->bin->rawstr);
	bool opened = r_bin_open (core->bin, uri, &opt);

	if (opened) {
		// Metamorphic / consistency oracle on the compiler string:
		// if the ELF object was parsed and has a .comment section, the
		// public RBinInfo must expose a NUL-terminated lang/compiler string.
		// Re-running the bin parse must yield a consistent result (idempotent
		// reparse). r_bin_reload re-enters r_bin_open_io with the same bytes.
		RBinFile *bf = r_bin_cur (core->bin);
		if (bf && bf->o && bf->o->info) {
			RBinInfo *i1 = bf->o->info;
			// Snapshot a bounded copy of fields that the touched code path
			// (compiler/.comment parsing) can influence indirectly.
			char *comp1 = i1->compiler ? strdup (i1->compiler) : NULL;

			// Reload: second trip through the exact same region.
			r_bin_reload (core->bin, fd, 0);

			RBinFile *bf2 = r_bin_cur (core->bin);
			if (bf2 && bf2->o && bf2->o->info) {
				RBinInfo *i2 = bf2->o->info;
				char *comp2 = i2->compiler ? strdup (i2->compiler) : NULL;

				// Idempotence oracle: parsing identical bytes twice must
				// produce the same compiler string (or both NULL). A
				// divergence here indicates nondeterministic / corrupted
				// parsing of the .comment region.
				bool c1null = (comp1 == NULL);
				bool c2null = (comp2 == NULL);
				if (c1null != c2null) {
					fprintf (stderr,
						"[oracle:compiler-null-mismatch] reparse disagreed on presence of compiler string\n");
					std::abort ();
				}
				if (comp1 && comp2 && strcmp (comp1, comp2) != 0) {
					fprintf (stderr,
						"[oracle:compiler-value-mismatch] reparse produced different compiler string\n");
					std::abort ();
				}
				free (comp2);
			}
			free (comp1);
		}
	}

	r_core_free (core);
	return 0;
}