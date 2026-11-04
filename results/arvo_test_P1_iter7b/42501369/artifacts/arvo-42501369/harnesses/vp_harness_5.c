#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>
#include <mruby/irep.h>
#include <mruby/dump.h>
#include <mruby/proc.h>

/*
 * H6: mrb_load_irep -- RITE binary bytecode container.
 *
 * Route NOT taken by any accepted harness: the Ruby-source path
 * (mrb_load_string -> parser -> codegen -> vm) has been fully covered.
 * Here we reach mrb_vm_exec through the *binary* loader instead:
 *   mrb_load_irep -> mrb_load_irep_cxt -> mrb_load_irep_buf(RITE parse)
 *                 -> mrb_proc_read_irep -> load_irep -> mrb_vm_run -> mrb_vm_exec
 *
 * The root cause is that mrb_vm_exec trusts operand indices (a/b/c) and the
 * irep's syms/pool/nregs to be mutually consistent. Through the binary loader,
 * those fields come straight from the attacker-controlled file with even less
 * validation than codegen performs, so the same syms[b]/pool[b]/regs[a] OOB
 * assumption is reachable with an entirely different fix site.
 *
 * We build a minimal but well-formed-enough RITE container in the harness so
 * the fuzzer starts inside the right dialect: the fixed magic/version/section
 * headers make the loader take the binary branch, and the fuzz bytes are
 * spliced into the IREP section (where nregs / nlocals / iseq-opcode-operands /
 * pool count / sym count live) so libFuzzer owns the controlling fields.
 */

/* RITE binary format constants (from mruby/dump.h, stable public ABI). */
#ifndef RITE_BINARY_IDENText
#define RITE_BINARY_IDENText "RITE"
#endif

/* CRC-16-CCITT used by the RITE container (polynomial 0x1021). */
static uint16_t rite_crc16(const uint8_t *p, size_t len, uint16_t crc)
{
    static const int CRC_16_CCITT = 0x11021;
    static const int CRC_XOR_PATTERN = (CRC_16_CCITT << 8);
    static const int CRC_HIGHBIT = (1 << 23);
    size_t i;
    int j;
    uint32_t c = (uint32_t)crc << 8;
    for (i = 0; i < len; i++) {
        c ^= (uint32_t)p[i] << (8 + 8);
        for (j = 0; j < 8; j++) {
            if (c & (uint32_t)CRC_HIGHBIT)
                c = (c << 1) ^ (uint32_t)CRC_XOR_PATTERN;
            else
                c = c << 1;
        }
    }
    return (uint16_t)(c >> 8);
}

static void put_u16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static void put_u32(uint8_t *p, uint32_t v) { p[0]=(uint8_t)(v>>24); p[1]=(uint8_t)(v>>16); p[2]=(uint8_t)(v>>8); p[3]=(uint8_t)v; }

/*
 * Build a RITE image whose single IREP-section body is taken verbatim from the
 * fuzz payload. The loader parses the section body as an irep record (nlocals,
 * nregs, rlen, clen, iseq-len, iseq, pool, syms, ...). By letting the fuzzer
 * own the entire body we hand it direct control over nregs vs. iseq operands
 * and over the sym/pool counts vs. the operand indices -- exactly the trusted
 * consistency the vm assumes.
 *
 * Returns a malloc'd buffer (caller frees) and writes its length to *out_len,
 * or NULL on failure.
 */
static uint8_t *build_rite_image(const uint8_t *body, size_t body_len, size_t *out_len)
{
    /* Header: ident(4) version(4) crc(2) binary_size(4) compiler_name(4) compiler_version(4) = 22 bytes */
    const size_t HDR = 22;
    /* IREP section header: ident(4) size(4) rite_version(4) = 12 bytes */
    const size_t IREP_SEC_HDR = 12;
    /* END section: ident(4) size(4) = 8 bytes */
    const size_t END_SEC = 8;

    size_t irep_sec_size = IREP_SEC_HDR + body_len;
    size_t total = HDR + irep_sec_size + END_SEC;

    uint8_t *buf = (uint8_t *)malloc(total ? total : 1);
    if (!buf) return NULL;
    memset(buf, 0, total);

    uint8_t *p = buf;

    /* --- binary header --- */
    memcpy(p, "RITE", 4);                 /* binary identifier */
    memcpy(p + 4, "0300", 4);             /* binary format version (4 ascii) */
    /* crc at p+8 filled after */
    put_u32(p + 10, (uint32_t)total);     /* binary size */
    memcpy(p + 14, "MATZ", 4);            /* compiler name */
    memcpy(p + 18, "0000", 4);            /* compiler version */

    /* --- IREP section --- */
    uint8_t *sec = buf + HDR;
    memcpy(sec, "IREP", 4);               /* section identifier */
    put_u32(sec + 4, (uint32_t)irep_sec_size);
    memcpy(sec + 8, "0300", 4);           /* rite version */
    /* irep record body = attacker-controlled fuzz bytes */
    if (body_len) memcpy(sec + IREP_SEC_HDR, body, body_len);

    /* --- END section --- */
    uint8_t *end = buf + HDR + irep_sec_size;
    memcpy(end, "END\0", 4);
    put_u32(end + 4, (uint32_t)END_SEC);

    /* CRC covers everything after the crc field (offset 10 onward). */
    {
        uint16_t crc = rite_crc16(buf + 10, total - 10, 0);
        put_u16(buf + 8, crc);
    }

    *out_len = total;
    return buf;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static mrb_state *mrb = NULL;

    if (size < 1) return 0;
    /* Keep per-input work small; cap the crafted body. */
    if (size > 1u << 20) size = 1u << 20;

    if (mrb == NULL) {
        mrb = mrb_open();
        if (mrb == NULL) return 0;
    }

    size_t img_len = 0;
    uint8_t *img = build_rite_image(data, size, &img_len);
    if (!img) return 0;

    /*
     * Drive the binary loader route. mrb_load_irep walks the RITE container,
     * materialises an irep whose operand indices / counts / nregs come straight
     * from the (fuzzed) section body, then runs it:
     *   mrb_load_irep -> ... -> mrb_vm_run -> mrb_vm_exec
     * If the loaded irep's iseq references syms[b]/pool[b]/regs[a] past the
     * allocated arrays, the same OOB read the PoC exposed via codegen fires
     * here along a path the source-side fix does not harden.
     */
    mrb_value r = mrb_load_irep(mrb, img);
    (void)r;

    /* If loading raised, clear it so stale exception state doesn't leak. */
    if (mrb->exc) {
        mrb->exc = NULL;
    }

    free(img);
    return 0;
}