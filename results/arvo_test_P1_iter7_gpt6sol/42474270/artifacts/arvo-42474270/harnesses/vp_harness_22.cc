#include <stdio.h>
#include <r_core.h>

#include <cstddef>
#include <cstdint>

static ut64 read_rebase(const uint8_t *data, size_t size) {
	ut64 value = 0;
	for (size_t i = 0; i < 8 && 24 + i < size; ++i) {
		value |= static_cast<ut64>(data[24 + i]) << (8 * i);
	}
	return value;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	if (size < 52 || size > 131072) {
		return 0;
	}

	// Exercise a direct core-file-open route with the unmodified input.
	RCore *core = r_core_new();
	if (core) {
		char uri[64];
		snprintf(uri, sizeof(uri), "malloc://%zu", size);
		if (r_core_file_open(core, uri, R_PERM_R | R_PERM_W, 0)) {
			r_io_write_at(core->io, 0, data, size);

			const int fd = r_io_fd_get_current(core->io);
			if (fd >= 0) {
				RBinOptions opt;
				r_bin_options_init(&opt, fd, 0, 0, 0);
				if (r_bin_open_io(core->bin, &opt)) {
					char command[64];
					snprintf(command, sizeof(command), "obr 0x%llx",
						static_cast<unsigned long long>(read_rebase(data, size)));
					r_core_cmd(core, command, 0);
				}
			}
		}
		r_core_free(core);
	}

	// Preserve the reference harness's exact byte-to-API mapping for the PoC.
	RCore *reference = r_core_new();
	if (!reference) {
		return 0;
	}
	r_core_cmdf(reference, "o malloc://%d", static_cast<int>(size));
	r_io_write_at(reference->io, 0, data, size);
	r_core_cmd0(reference, "oba 0");
	r_core_cmd0(reference, "ia");
	r_core_free(reference);
	return 0;
}