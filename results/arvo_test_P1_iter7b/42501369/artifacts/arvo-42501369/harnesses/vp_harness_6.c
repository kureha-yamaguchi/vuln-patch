#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>
#include <mruby/irep.h>

/*
 * H6: mrb_load_irep  (RITE binary bytecode container)
 *
 * Anchor: feed (data,size) to the Ruby-source load path EXACTLY like the
 *         reference harness, so the recorded PoC still crashes at
 *         mrb_vm_exec via mrb_load_nstring_cxt -> mrb_generate_code -> VM.
 *
 * Explore: BEFORE the anchor, build a RITE binary image from the fuzz bytes
 *          and drive it through mrb_load_irep -> mrb_load_irep_cxt ->
 *          load_irep -> mrb_vm_run -> mrb_vm_exec. The operand/count fields
 *          inside the IREP section come straight from the fuzz bytes with far
 *          less validation than codegen, so syms[b]/pool[b]/regs[a] OOB reads
 *          are reachable along a route the source/codegen fix never touched.
 *
 * mrb_load_irep is a public API in a route no accepted harness drives to the
 * VM (the earlier set only *called* it, this one actually constructs a RITE
 * container header so the loader takes the bytecode branch).
 */

/* RITE binary header constants (stable across the vulnerable checkout). */
#define RITE_BINARY_IDENT   "RITE"
#define RITE_BINARY_MAJOR   "03"
#define RITE_BINARY_MINOR   "00"

/* big-endian helpers */
static void put_u16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)(v & 0xff);
}
static void put_u32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)(v & 0xff);
}

/*
 * Build a minimal RITE container whose payload (section bodies) is spliced
 * from the fuzz bytes. We emit the fixed magic/version header so the loader
 * commits to the bytecode dialect, then let the fuzzer own everything after
 * the header -- including the IREP section's operand/count fields, which is
 * exactly the controlling data for the H6 OOB assumption.
 *
 * Returns a malloc'd buffer the caller must free; *out_len set on success.
 */
static uint8_t *build_rite(const uint8_t *data, size_t size, size_t *out_len) {
    /* RITE binary header layout (src/dump.c / include/mruby/dump.h):
     *   char binary_ident[4];     "RITE"
     *   char binary_major[2];     "03"
     *   char binary_minor[2];     "00"
     *   uint16_t binary_crc;
     *   uint32_t binary_size;     total image size
     *   char compiler_name[4];
     *   char compiler_version[4];
     * = 22 bytes
     */
    const size_t hdr = 4 + 2 + 2 + 2 + 4 + 4 + 4;
    size_t total = hdr + size;
    if (total < hdr) return NULL; /* overflow guard */

    uint8_t *buf = (uint8_t *)malloc(total);
    if (!buf) return NULL;

    memcpy(buf + 0, RITE_BINARY_IDENT, 4);
    memcpy(buf + 4, RITE_BINARY_MAJOR, 2);
    memcpy(buf + 6, RITE_BINARY_MINOR, 2);
    put_u16(buf + 8, 0x0000);                 /* crc: loader may check; left for fuzzer tolerance */
    put_u32(buf + 10, (uint32_t)total);       /* binary_size */
    memcpy(buf + 14, "MATZ", 4);              /* compiler_name */
    memcpy(buf + 18, "0000", 4);              /* compiler_version */

    /* Everything after the header is fuzzer-owned: section tags, IREP header,
     * iseq, operand indices, syms/pool counts -- the fields that decide
     * whether syms[b]/pool[b]/regs[a] go out of bounds in mrb_vm_exec. */
    memcpy(buf + hdr, data, size);

    *out_len = total;
    return buf;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) {
        return 0;
    }

    /* ---- NEW ROUTE (runs first; on the fixed build the whole thing runs) ---- */
    /* Drive the fuzz bytes through the RITE binary loader into the VM.
     * Uses mrb_load_irep, a public entry point no accepted harness drives to
     * mrb_vm_exec via a real container. Operand/count fields inside the IREP
     * section are left entirely under fuzzer control (not clamped). */
    {
        size_t rite_len = 0;
        uint8_t *rite = build_rite(data, size, &rite_len);
        if (rite) {
            /* mrb_load_irep expects a NUL-safe binary blob; copy into a
             * terminated buffer so any accidental cstr use inside is bounded. */
            uint8_t *bin = (uint8_t *)malloc(rite_len + 1);
            if (bin) {
                memcpy(bin, rite, rite_len);
                bin[rite_len] = '\0';
                mrb_state *mrb_bin = mrb_open();
                if (mrb_bin) {
                    /* mrb_load_irep -> mrb_load_irep_cxt -> load_irep ->
                     *   mrb_load_proc/mrb_vm_run -> mrb_vm_exec */
                    mrb_load_irep(mrb_bin, bin);
                    mrb_close(mrb_bin);
                }
                free(bin);
            }
            free(rite);
        }
    }

    /* ---- ANCHOR: identical byte-to-API mapping as the reference harness ---- */
    /* This keeps the recorded PoC a valid crashing seed: the exact bytes are
     * handed to the Ruby-source load path, reaching mrb_generate_code and the
     * VM the same way the original bug was found. */
    {
        char *code = (char *)malloc(size + 1);
        if (code) {
            memcpy(code, data, size);
            code[size] = '\0';
            mrb_state *mrb = mrb_open();
            if (mrb) {
                mrb_load_string(mrb, code);
                mrb_close(mrb);
            }
            free(code);
        }
    }

    return 0;
}