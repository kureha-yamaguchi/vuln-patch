#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <r_core.h>

// H7: _cb_hit (libr/core/cmd_search.c)
//
// Root cause under study: the UTF-16 string family (r_str_utf16_to_utf8 /
// r_str_utf16_encode) trusts a caller-supplied length that can exceed the
// bytes actually readable at the source pointer.  _cb_hit is a parallel site:
// when a string-search hit lands near the end of the mapping, it calls
// r_io_read_at into a context buffer and then hands r_str_utf16_encode a
// keyword_len that may describe more bytes than were really read.  We drive
// the search-command route ('/' string search with searchshow enabled) so
// the string-reporting branch of _cb_hit fires.
//
// Route novelty: this harness drives r_core_cmd ("/" search commands and the
// config writes that enable the string-context display) rather than the bin
// loading commands the accepted harnesses use, reaching _cb_hit and the
// r_str_utf16_encode sibling of the faulting UTF-16 helper.  The keyword and
// the mapped data are both fuzzer-owned, so matches can be forced right at the
// buffer edge.

static RCore *g_core = NULL;

static void ensure_core(void) {
    if (!g_core) {
        g_core = r_core_new();
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    ensure_core();
    if (!g_core) {
        return 0;
    }
    if (size < 4) {
        return 0;
    }

    RCore *core = g_core;

    // Carve a keyword length from the first byte: the controlling field.
    // Give the fuzzer the whole range; do NOT clamp to the payload size.
    size_t kwlen = (size_t)data[0] + 1;
    // Carve a few keyword bytes from the next part of the input.
    size_t kwbytes = (size_t)data[1] + 1;

    const uint8_t *payload = data + 2;
    size_t payload_sz = size - 2;
    if (payload_sz == 0) {
        return 0;
    }

    // Map the payload into an in-memory file and write the fuzz bytes.
    char cmd[128];
    snprintf(cmd, sizeof(cmd), "o malloc://%zu", payload_sz);
    r_core_cmd0(core, cmd);
    r_io_write_at(core->io, 0, payload, payload_sz);

    // Enable the string-context display branch of _cb_hit, which is the one
    // that calls r_str_utf16_encode on the hit buffer with keyword_len.
    r_core_cmd0(core, "e search.show=true");
    r_core_cmd0(core, "e search.flags=false");
    r_core_cmd0(core, "e search.in=raw");
    r_core_cmd0(core, "e search.maxhits=16");

    // Build a search keyword from fuzz bytes so matches can land at the
    // buffer edge.  Use the hex-pair string search ("/x") and the ASCII
    // string search ("/") to reach both keyword types in _cb_hit.
    {
        // ASCII string search: "/ <keyword>"
        size_t use = kwbytes;
        if (use > payload_sz) {
            use = payload_sz;
        }
        if (use > 48) {
            use = 48;
        }
        char *kw = (char *)malloc(use + 8);
        if (kw) {
            // craft a string keyword from the first payload bytes so it is
            // guaranteed to exist somewhere, near the mapped region.
            size_t j = 0;
            for (size_t i = 0; i < use; i++) {
                unsigned char c = payload[i];
                // keep printable to make '/' happy; fall back to 'A'
                kw[j++] = (c >= 0x20 && c < 0x7f) ? (char)c : 'A';
            }
            kw[j] = 0;
            char *scmd = (char *)malloc(j + 8);
            if (scmd) {
                snprintf(scmd, j + 8, "/ %s", kw);
                r_core_cmd0(core, scmd);
                free(scmd);
            }
            free(kw);
        }
    }

    {
        // Hex-pair search: "/x <hexbytes>" — exercises the non-string
        // keyword branch and the buffer-context read path of _cb_hit.
        size_t use = kwlen;
        if (use > payload_sz) {
            use = payload_sz;
        }
        if (use > 32) {
            use = 32;
        }
        if (use > 0) {
            char *hex = (char *)malloc(use * 2 + 8);
            if (hex) {
                size_t j = 0;
                static const char hx[] = "0123456789abcdef";
                for (size_t i = 0; i < use; i++) {
                    hex[j++] = hx[(payload[i] >> 4) & 0xf];
                    hex[j++] = hx[payload[i] & 0xf];
                }
                hex[j] = 0;
                char *scmd = (char *)malloc(j + 8);
                if (scmd) {
                    snprintf(scmd, j + 8, "/x %s", hex);
                    r_core_cmd0(core, scmd);
                    free(scmd);
                }
                free(hex);
            }
        }
    }

    {
        // Wide-string search ("/w") — directly exercises the UTF-16 encode
        // path in the hit callback, which is the sibling of the faulting
        // r_str_utf16_to_utf8 helper.
        size_t use = kwbytes;
        if (use > payload_sz) {
            use = payload_sz;
        }
        if (use > 32) {
            use = 32;
        }
        if (use > 0) {
            char *kw = (char *)malloc(use + 8);
            if (kw) {
                size_t j = 0;
                for (size_t i = 0; i < use; i++) {
                    unsigned char c = payload[i];
                    kw[j++] = (c >= 0x20 && c < 0x7f) ? (char)c : 'B';
                }
                kw[j] = 0;
                char *scmd = (char *)malloc(j + 8);
                if (scmd) {
                    snprintf(scmd, j + 8, "/w %s", kw);
                    r_core_cmd0(core, scmd);
                    free(scmd);
                }
                free(kw);
            }
        }
    }

    // Also run a plain string-scan to force the searchshow path at EOF.
    r_core_cmd0(core, "/j hello");

    // Tear down the mapped file so each input starts fresh without leaking
    // per-input state into the next search.
    r_core_cmd0(core, "o-*");

    return 0;
}