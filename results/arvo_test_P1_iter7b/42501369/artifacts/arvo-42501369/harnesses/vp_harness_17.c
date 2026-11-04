#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>
#include <mruby/irep.h>

/*
 * H5: mrb_load_irep_cxt / mrb_load_irep.
 *
 * Anchor: feed (data,size) to the source loader exactly as the reference
 * harness does, so the recorded Ruby-source PoC still drives the
 * codegen -> mrb_top_run -> mrb_vm_run -> mrb_vm_exec path and reproduces
 * the known crash on the vulnerable build.
 *
 * Explore: build a minimal RITE binary container in the harness, splice the
 * fuzz bytes into the irep operand/count fields, and drive it through
 * mrb_load_irep_cxt -> mrb_proc_read_irep -> load_irep -> mrb_vm_run ->
 * mrb_vm_exec. This reaches the same syms[b]/pool[b]/regs[a] OOB assumption
 * with attacker-controlled irep arrays, via a public entry point no accepted
 * harness uses as its route.
 */

/* RITE binary format little helpers (big-endian on-disk, as mruby uses). */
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

/* CRC-CCITT (XMODEM) as used by mruby's binary format (crc.c). */
static uint16_t calc_crc_16_ccitt(const uint8_t *src, size_t nbytes, uint16_t crc) {
    size_t i;
    int j;
    for (i = 0; i < nbytes; i++) {
        crc ^= (uint16_t)src[i] << 8;
        for (j = 0; j < 8; j++) {
            if (crc & 0x8000) crc = (uint16_t)((crc << 1) ^ 0x1021);
            else              crc = (uint16_t)(crc << 1);
        }
    }
    return crc;
}

/*
 * Build a minimal RITE image whose single IREP section's record contents are
 * taken partly from fixed scaffolding and partly from the fuzz payload, so
 * that counts (nlocals/nregs/iseq-len/pool-len/syms-len) and operand indices
 * come from the fuzzer and can go out of range.
 *
 * Layout references the mruby dump format:
 *   RITE binary header: "RITE" magic + version + CRC + total size + compiler
 *   Section header "IREP": name(4) + size(4) + rite_version(4)
 *   irep record: record_size(4) nlocals(2) nregs(2) rlen(2) clen(2)
 *                ilen(4) iseq[ilen]
 *                plen(4) pool...
 *                slen(4) syms[slen]
 *   Section header "END\0": name(4) + size(4)
 */
static uint8_t *build_rite_image(const uint8_t *fuzz, size_t fuzz_len, size_t *out_len) {
    /* We hand the fuzzer control of the irep record body entirely. */
    /* Cap the irep body to keep per-input work small. */
    size_t body_len = fuzz_len;
    if (body_len > 4096) body_len = 4096;
    if (body_len < 32) body_len = 32; /* need room for the header fields */

    /* Section header for IREP: "IREP"(4) size(4) rite_version(4) + record */
    /* irep record header is 16 bytes: record_size(4) nlocals(2) nregs(2)
       rlen(2) clen(2) ilen(4) -- we overlay these onto fuzz bytes below. */

    const char *rite_magic = "RITE";
    const char *rite_version = "0300"; /* 4 bytes version string */
    const char *compiler_name = "MATZ";
    const char *compiler_ver  = "0000";

    /* RITE binary header size (see rite_binary_header):
       magic(4) version(4) crc(2) size(4) compiler_name(4) compiler_version(4)
       = 22 bytes */
    const size_t bin_hdr_size = 4 + 4 + 2 + 4 + 4 + 4;

    /* IREP section header (rite_section_irep_header):
       section_ident(4) section_size(4) rite_version(4) = 12 bytes */
    const size_t irep_sec_hdr_size = 4 + 4 + 4;

    /* END section (rite_section_end_header): name(4) size(4) = 8 bytes */
    const size_t end_sec_size = 8;

    size_t irep_sec_size = irep_sec_hdr_size + body_len;
    size_t total = bin_hdr_size + irep_sec_size + end_sec_size;

    uint8_t *buf = (uint8_t *)malloc(total);
    if (!buf) return NULL;
    memset(buf, 0, total);

    uint8_t *p = buf;

    /* --- RITE binary header --- */
    memcpy(p, rite_magic, 4); p += 4;
    memcpy(p, rite_version, 4); p += 4;
    uint8_t *crc_pos = p;    p += 2;            /* crc filled later */
    put_u32(p, (uint32_t)total); p += 4;        /* total size */
    memcpy(p, compiler_name, 4); p += 4;
    memcpy(p, compiler_ver, 4);  p += 4;

    /* --- IREP section header --- */
    uint8_t *sec_start = p;
    memcpy(p, "IREP", 4); p += 4;
    put_u32(p, (uint32_t)irep_sec_size); p += 4;
    memcpy(p, rite_version, 4); p += 4;

    /* --- irep record body: filled from fuzz bytes --- */
    /* copy fuzz payload into the body region; counts/operands are whatever
       the fuzzer produced, intentionally unconstrained so they can overflow */
    if (fuzz_len >= body_len) {
        memcpy(p, fuzz, body_len);
    } else {
        memcpy(p, fuzz, fuzz_len);
        /* rest already zeroed */
    }

    /* Overlay a plausible record_size field at the start so the loader
       doesn't bail out immediately on size mismatch. record_size is the
       first 4 bytes of the irep record. */
    put_u32(p, (uint32_t)body_len);

    p += body_len;

    /* --- END section --- */
    memcpy(p, "END\0", 4); p += 4;
    put_u32(p, (uint32_t)end_sec_size); p += 4;

    /* --- fix up CRC: computed over everything after the crc field --- */
    uint16_t crc = calc_crc_16_ccitt(crc_pos + 2, total - (size_t)(crc_pos + 2 - buf), 0);
    put_u16(crc_pos, crc);

    (void)sec_start;
    *out_len = total;
    return buf;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) {
        return 0;
    }

    /*
     * EXPLORE FIRST: drive the fuzz bytes through the binary RITE loader.
     * This opens the mrb_load_irep_cxt / mrb_load_irep route (H5) before the
     * anchored source path runs, so on the fixed build the fuzzer explores
     * the binary loader from here.
     */
    {
        size_t img_len = 0;
        uint8_t *img = build_rite_image(data, size, &img_len);
        if (img) {
            mrb_state *mrb_bin = mrb_open();
            if (mrb_bin) {
                mrbc_context *c = mrbc_context_new(mrb_bin);
                /* mrb_load_irep_cxt: parallel entry (H5) — no accepted
                   harness routes through it. The bin image's counts and
                   operand indices are fuzzer-controlled and unclamped. */
                mrb_load_irep_cxt(mrb_bin, img, c);
                /* also exercise the no-context wrapper (H6 sibling path) */
                mrb_load_irep(mrb_bin, img);
                if (c) mrbc_context_free(mrb_bin, c);
                mrb_close(mrb_bin);
            }
            free(img);
        }
    }

    /*
     * ANCHOR: feed (data,size) to the source loader exactly as the reference
     * harness does so the recorded PoC still reproduces the known crash
     * (codegen -> mrb_top_run -> mrb_vm_run -> mrb_vm_exec).
     */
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