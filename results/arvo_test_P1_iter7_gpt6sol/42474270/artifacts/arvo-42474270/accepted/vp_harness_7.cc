#include <stdio.h>
#include <r_core.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size > (1u << 20)) {
		return 0;
	}

	RCore *core = r_core_new();
	if (!core) {
		return 0;
	}

	// Preserve the reference harness's mapping from input bytes to IO.
	r_core_cmdf(core, "o malloc://%d", static_cast<int>(size));
	r_io_write_at(core->io, 0, data, size);

	// Parse those same IO bytes through a different public entry point
	// before the reference harness's binary-load command.
	const int fd = r_io_fd_get_current(core->io);
	if (fd >= 0) {
		char uri[64];
		snprintf(uri, sizeof(uri), "malloc://%d", static_cast<int>(size));

		RBinOptions opt;
		r_bin_options_init(&opt, fd, 0, 0, 0);
		r_bin_open(core->bin, uri, &opt);
	}

	r_core_cmd0(core, "oba 0");
	r_core_cmd0(core, "ia");
	r_core_free(core);
	return 0;
}