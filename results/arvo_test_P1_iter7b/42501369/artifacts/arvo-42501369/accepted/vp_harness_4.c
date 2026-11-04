#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>
#include <mruby/irep.h>
#include <mruby/dump.h>

/*
 * H5: mrb_load_irep_cxt — the binary (RITE) loader route into the VM.
 *
 * The PoC's root cause is that mrb_vm_exec trusts operand indices (a,b,c)
 * and the irep's syms/pool/nregs arrays to be mutually consistent. Through
 * the Ruby-source path the inconsistency has to be coaxed out of the
 * code generator. Through the BINARY loader (mrb_proc_read_irep) the
 * operand indices and array counts come STRAIGHT FROM THE FILE with far
 * less validation, so a crafted RITE image can place out-of-range b/a
 * fields directly into an irep whose syms/pool are undersized — exactly the
 * same OOB-read assumption at a fix site the source/codegen patch cannot
 * cover.
 *
 * This harness builds a minimal valid RITE container in-memory, with the
 * magic/version/section-table fixed so the loader takes the IREP branch,
 * and splices fuzz bytes into the iseq operand fields and the syms/pool
 * counts so an out-of-range operand index can survive into mrb_vm_exec.
 *
 * It also still drives the Ruby-source path (mrb_load_string) as a route-in
 * so the recorded PoC remains a valid seed, but the DISTINCT route here is
 * the binary loader entry point (mrb_load_irep), which no accepted harness
 * calls.
 */

/* ---- minimal RITE serialisation helpers (big-endian) ---- */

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

/* CRC-CCITT (XMODEM) as used by mruby dump format for section checks. */
static uint16_t rite_crc16(const uint8_t *src, size_t nbytes, uint16_t crc) {
    size_t i;
    int j;
    for (i = 0; i < nbytes; i++) {
        crc ^= (uint16_t)src[i] << 8;
        for (j = 0; j < 8; j++) {
            if (crc & 0x8000) crc = (uint16_t)((crc << 1) ^ 0x1021);
            else crc = (uint16_t)(crc << 1);
        }
    }
    return crc;
}

/*
 * Build a RITE image carrying one IREP section.
 *
 * Layout (version-independent header fields are fixed; operand-bearing
 * fields are carved from the fuzz bytes). We follow the RITE binary section
 * layout used by src/load.c / mrb_proc_read_irep:
 *
 *   RITE header:  "RITE" + binary-version(4) + crc(2) + total-size(4)
 *                 + compiler-name(4) + compiler-version(4)
 *   IREP section: "IREP" + section-size(4) + rite-version(4)
 *                 + record ...
 *   record: record-size(4) + nlocals(2) + nregs(2) + rlen(2)
 *           + clen(2) + ilen(4) + iseq... + pool(plen=0) + syms(slen)
 *   END section:  "END\0" + section-size(4)
 *
 * We deliberately let nregs, ilen, iseq operand bytes and slen be driven by
 * the fuzz input so out-of-range operands survive into mrb_vm_exec.
 */
static uint8_t *build_rite(const uint8_t *data, size_t size, size_t *out_len) {
    /* Carve control fields from the head of the fuzz input. */
    uint16_t nlocals = 1;
    uint16_t nregs;
    uint16_t slen;      /* symbol count (can be 0, undersizing syms[]) */
    uint32_t ilen;      /* bytecode length */
    const uint8_t *payload;
    size_t payload_len;

    if (size < 8) return NULL;

    nregs = (uint16_t)(data[0] | ((uint16_t)data[1] << 8));
    slen  = (uint16_t)(data[2] | ((uint16_t)data[3] << 8));
    ilen  = (uint32_t)(data[4] | ((uint32_t)data[5] << 8));

    payload = data + 6;
    payload_len = size - 6;

    /* Keep sizes bounded so we stay fast, but DO NOT clamp the operand
       index values that drive the OOB — only the overall buffer length. */
    if (ilen > 1024) ilen = 1024;
    if (slen > 256)  slen = 256;
    /* nregs intentionally not clamped: an under-reported nregs vs operand
       'a' is itself one of the sibling assumptions. */

    /* iseq bytes come from the payload; if the payload is short, zero-fill. */
    {
        uint8_t *iseq = NULL;
        uint8_t *syms_blob = NULL;
        size_t syms_blob_len = 0;
        size_t i;

        if (ilen > 0) {
            iseq = (uint8_t *)malloc(ilen);
            if (!iseq) return NULL;
            for (i = 0; i < ilen; i++) {
                iseq[i] = (i < payload_len) ? payload[i] : 0;
            }
        }

        /* Build the symbol blob: slen entries, each u16 length + bytes + NUL.
           Use short synthetic symbols derived from the payload. */
        {
            size_t cap = (size_t)slen * 4 + 8;
            size_t off = 0;
            uint16_t s;
            syms_blob = (uint8_t *)malloc(cap);
            if (!syms_blob) { free(iseq); return NULL; }
            for (s = 0; s < slen; s++) {
                /* each symbol: u16 len + 1 byte + trailing NUL */
                put_u16(syms_blob + off, 1); off += 2;
                syms_blob[off++] = (uint8_t)('a' + (s & 15));
                syms_blob[off++] = 0;
            }
            syms_blob_len = off;
        }

        /* Record body (after the 4-byte record-size field): */
        {
            /* header fields: nlocals(2) nregs(2) rlen(2) clen(2) ilen(4) */
            size_t rec_hdr = 2 + 2 + 2 + 2 + 4;
            size_t pool_hdr = 4;          /* plen(4) = 0 */
            size_t sym_hdr = 4;           /* slen(4) */
            size_t rec_body = rec_hdr + ilen + pool_hdr + sym_hdr + syms_blob_len;
            size_t rec_total = 4 + rec_body; /* leading record-size(4) */

            size_t irep_sec_body = 4 /*rite-version*/ + rec_total;
            size_t irep_sec = 4 /*"IREP"*/ + 4 /*secsize*/ + irep_sec_body;

            size_t end_sec = 4 /*"END\0"*/ + 4 /*secsize*/;

            size_t rite_hdr = 4 + 4 + 2 + 4 + 4 + 4; /* magic,ver,crc,size,comp,compver */
            size_t total = rite_hdr + irep_sec + end_sec;

            uint8_t *buf = (uint8_t *)malloc(total);
            uint8_t *p;
            if (!buf) { free(iseq); free(syms_blob); return NULL; }

            p = buf;

            /* ---- RITE header ---- */
            memcpy(p, "RITE", 4); p += 4;
            memcpy(p, "0300", 4); p += 4;             /* binary version */
            /* crc placeholder, filled after */
            put_u16(p, 0); p += 2;
            put_u32(p, (uint32_t)total); p += 4;       /* total size */
            memcpy(p, "MATZ", 4); p += 4;              /* compiler name */
            memcpy(p, "0000", 4); p += 4;              /* compiler version */

            /* ---- IREP section ---- */
            memcpy(p, "IREP", 4); p += 4;
            put_u32(p, (uint32_t)irep_sec); p += 4;    /* section size */
            memcpy(p, "0300", 4); p += 4;              /* rite version */

            /* record */
            put_u32(p, (uint32_t)rec_total); p += 4;
            put_u16(p, nlocals); p += 2;
            put_u16(p, nregs);   p += 2;
            put_u16(p, 0);       p += 2;               /* rlen (child ireps) */
            put_u16(p, 0);       p += 2;               /* clen (catch) */
            put_u32(p, ilen);    p += 4;
            if (ilen) { memcpy(p, iseq, ilen); p += ilen; }

            /* pool: plen = 0 */
            put_u32(p, 0); p += 4;

            /* syms */
            put_u32(p, (uint32_t)slen); p += 4;
            if (syms_blob_len) { memcpy(p, syms_blob, syms_blob_len); p += syms_blob_len; }

            /* ---- END section ---- */
            memcpy(p, "END\0", 4); p += 4;
            put_u32(p, (uint32_t)end_sec); p += 4;

            /* fill CRC: computed over everything after the crc field. */
            {
                size_t crc_field_off = 4 + 4;          /* after magic+version */
                size_t crc_start = crc_field_off + 2;  /* skip crc field */
                uint16_t crc = rite_crc16(buf + crc_start, total - crc_start, 0);
                put_u16(buf + crc_field_off, crc);
            }

            free(iseq);
            free(syms_blob);
            *out_len = total;
            return buf;
        }
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    static int inited = 0;
    (void)inited;

    if (size < 1) return 0;

    /* ---- Route A (anchor / seed compatibility): Ruby source path ----
       Keep the recorded PoC a valid seed: feed the raw bytes as a source
       string. This drives mrb_load_string -> ... -> mrb_vm_exec, the
       source-side variant, before we exercise the binary loader. */
    {
        mrb_state *mrb = mrb_open();
        if (mrb) {
            char *code = (char *)malloc(size + 1);
            if (code) {
                memcpy(code, data, size);
                code[size] = '\0';
                mrb_load_string(mrb, code);
                free(code);
            }
            mrb_close(mrb);
        }
    }

    /* ---- Route B (DISTINCT, H5): binary RITE loader path ----
       Build a RITE image whose iseq operands and syms count are carved from
       the fuzz input, then drive it through mrb_load_irep, which reaches
       mrb_proc_read_irep -> load_irep -> mrb_vm_run -> mrb_vm_exec. The
       operand indices here flow straight from the file, so an out-of-range
       b/a can reach the trusted syms[b]/regs[a] dereference along a path the
       codegen fix does not harden. */
    {
        size_t rite_len = 0;
        uint8_t *rite = build_rite(data, size, &rite_len);
        if (rite) {
            mrb_state *mrb = mrb_open();
            if (mrb) {
                /* The binary loader ignores the harness-provided length and
                   reads sizes from the container header; pass the image. */
                mrb_load_irep(mrb, rite);
                mrb_close(mrb);
            }
            free(rite);
        }
    }

    return 0;
}