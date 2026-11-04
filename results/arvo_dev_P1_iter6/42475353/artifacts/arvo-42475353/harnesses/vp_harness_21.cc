#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <r_core.h>

// PDB7 signature as used by libr/bin/pdb: "Microsoft C/C++ MSF 7.00\r\n\x1a""DS\0\0\0"
// PDB7_SIGNATURE_LEN = 32
static const char PDB7_SIG[] =
    "Microsoft C/C++ MSF 7.00\r\n\x1a""DS\0\0\0";
#define PDB7_SIG_LEN 32

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static RCore *core = NULL;
    if (!core) {
        core = r_core_new();
        if (!core) {
            return 0;
        }
    }

    // We need enough fuzz bytes to control the header integer fields.
    // After the 32-byte signature, pdb7_parse reads 5 little-endian ints:
    //   page_size, alloc_tbl_ptr, num_file_pages, root_size, reserved
    // We let the fuzzer own page_size and root_size so num_root_index_pages
    // (= count_pages(count_pages(root_size,page_size)*4, page_size)) and the
    // subsequent r_buf_read length (4 * num_root_index_pages) go out of range.
    if (size < 20) {
        return 0;
    }

    // Carve the controlling fields explicitly from the fuzz bytes.
    // Take 5 ints (20 bytes) from the front, give the fuzzer the full range.
    ut32 page_size      = (ut32)data[0] | ((ut32)data[1] << 8) |
                          ((ut32)data[2] << 16) | ((ut32)data[3] << 24);
    ut32 alloc_tbl_ptr  = (ut32)data[4] | ((ut32)data[5] << 8) |
                          ((ut32)data[6] << 16) | ((ut32)data[7] << 24);
    ut32 num_file_pages = (ut32)data[8] | ((ut32)data[9] << 8) |
                          ((ut32)data[10] << 16) | ((ut32)data[11] << 24);
    ut32 root_size      = (ut32)data[12] | ((ut32)data[13] << 8) |
                          ((ut32)data[14] << 16) | ((ut32)data[15] << 24);
    ut32 reserved       = (ut32)data[16] | ((ut32)data[17] << 8) |
                          ((ut32)data[18] << 16) | ((ut32)data[19] << 24);

    const uint8_t *payload = data + 20;
    size_t payload_len = size - 20;

    // Build the PDB7 container: 32-byte signature + 5 LE int fields + payload.
    size_t total = PDB7_SIG_LEN + 20 + payload_len;
    uint8_t *buf = (uint8_t *)malloc(total);
    if (!buf) {
        return 0;
    }
    memcpy(buf, PDB7_SIG, PDB7_SIG_LEN);
    uint8_t *p = buf + PDB7_SIG_LEN;
    memcpy(p +  0, &page_size, 4);
    memcpy(p +  4, &alloc_tbl_ptr, 4);
    memcpy(p +  8, &num_file_pages, 4);
    memcpy(p + 12, &root_size, 4);
    memcpy(p + 16, &reserved, 4);
    if (payload_len) {
        memcpy(p + 20, payload, payload_len);
    }

    // Open the crafted PDB7 bytes as an in-memory file.
    char cmd[128];
    snprintf(cmd, sizeof(cmd), "o malloc://%zu", total);
    r_core_cmd0(core, cmd);
    r_io_write_at(core->io, 0, buf, (int)total);

    // Drive the PDB parse path. "idp" / "idpi" load and parse PDB streams and
    // ultimately reach pdb7_parse -> r_buf_read with the file-controlled
    // 4 * num_root_index_pages length. These command entry points are not
    // exercised by the accepted harness set.
    r_core_cmd0(core, "idp");
    r_core_cmd0(core, "idpi");
    r_core_cmd0(core, "idpd");

    // Clean up the opened file(s) for this input so state doesn't accumulate.
    r_core_cmd0(core, "o-*");

    free(buf);
    return 0;
}