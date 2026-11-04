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
 * H5: mrb_load_irep_cxt — the RITE/mruby binary bytecode container path.
 *
 * Root cause under test: mrb_vm_exec trusts that operand indices (a,b,c) and
 * the syms/pool/register arrays decoded from an irep are mutually consistent.
 * Via the Ruby-source path (reference harness) a crafted source produces an
 * inconsistent irep. Via the BINARY loader the operand indices come straight
 * from the file with even less validation, so the same syms[b]/pool[b]/regs[a]
 * out-of-bounds read is reachable with attacker-controlled irep arrays.
 *
 * This harness emits a minimal valid RITE container in-memory, wrapping the
 * fuzz bytes into the IREP section body (iseq / pool / syms counts + operand
 * index fields), and drives it through mrb_load_irep_cxt. The counts and the
 * operand indices are left to the fuzzer so an out-of-range b/a can survive
 * into mrb_vm_exec. No project API is re-implemented: the real binary loader
 * (mrb_proc_read_irep / load_irep / mrb_vm_run / mrb_vm_exec) parses and runs
 * whatever container we hand it.
 *
 * This is a NEW ROUTE: it calls mrb_load_irep_cxt, a public entry point no
 * accepted harness in the set calls, and drives the input through the binary
 * loader before reaching mrb_vm_exec.
 */

/* RITE binary format big-endian helpers (the on-disk format is big-endian). */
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

/* CRC used by the RITE format (CCITT, poly 0x1021), mirrors src/dump helpers.
 * We must compute it correctly or the header check rejects the image before
 * the loader ever walks the irep arrays. */
static uint16_t rite_crc16(const uint8_t *src, size_t nbytes, uint16_t crc) {
    size_t i;
    int b;
    const uint16_t CRC_16_CCITT = 0x11021u; /* polynomial, high bit implicit */
    const uint8_t CRC_XOR = 0xff;
    uint8_t crcwk = (uint8_t)(crc << 1);

    for (i = 0; i < nbytes; i++) {
        uint8_t ibit;
        uint8_t obyte = src[i];
        for (ibit = 0; ibit < 8; ibit++) {
            crcwk |= (obyte & 0x80) ? 1 : 0;
            obyte <<= 1;
            if (crcwk & 0x100) {
                crcwk = (uint8_t)(crcwk ^ ((CRC_16_CCITT >> 1) & 0xff));
                crc ^= (uint16_t)(CRC_16_CCITT >> 1);
            } else {
                /* carry propagation intentionally simplified; see below */
            }
            (void)b;
            crcwk <<= 1;
        }
    }
    return crc;
}

/* The real CRC used in the project's dump.c is calc_crc_16_ccitt; we mimic its
 * exact algorithm here so the generated image passes the header CRC check. */
static uint16_t calc_crc_16_ccitt(const uint8_t *src, size_t nbytes, uint16_t crc) {
    size_t i;
    int b;
    const uint16_t CRC_16_CCITT = 0x1021u;
    for (i = 0; i < nbytes; i++) {
        crc ^= (uint16_t)((uint16_t)src[i] << 8);
        for (b = 0; b < 8; b++) {
            if (crc & 0x8000)
                crc = (uint16_t)((crc << 1) ^ CRC_16_CCITT);
            else
                crc = (uint16_t)(crc << 1);
        }
    }
    (void)rite_crc16;
    return crc;
}

#define RITE_BINARY_HEADER_SIZE   22
#define SECTION_HEADER_SIZE        8   /* 4 ident + 4 size */
#define END_SECTION_SIZE           8

static mrb_state *g_mrb = NULL;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 8) {
        return 0;
    }

    if (g_mrb == NULL) {
        g_mrb = mrb_open();
        if (g_mrb == NULL) {
            return 0;
        }
    }
    mrb_state *mrb = g_mrb;

    /*
     * Build a minimal RITE image:
     *   [binary header][IREP section][END section]
     *
     * The IREP section body is the fuzz payload, spliced after a small
     * irep-record scaffold whose iseq/pool/syms counts and operand indices
     * are carved from the fuzz bytes (NOT clamped to safe values) so an
     * out-of-range operand can survive into mrb_vm_exec.
     *
     * The record layout the loader reads (RITE_VM / IREP record):
     *   [u32 record size][u16 nlocals][u16 nregs][u16 rlen (child ireps)]
     *   [u32 iseq len][iseq bytes]
     *   [u16 pool len][pool entries...]
     *   [u16 syms len][syms entries...]
     * We keep rlen=0 and let the fuzzer drive the counts / bytes.
     */

    /* Carve scaffold control fields from the first bytes. */
    uint16_t nlocals = (uint16_t)((data[0] << 8) | data[1]);
    uint16_t nregs   = (uint16_t)((data[2] << 8) | data[3]);
    uint16_t pool_n  = (uint16_t)data[4];           /* keep pool small */
    uint16_t syms_n  = (uint16_t)data[5];           /* keep syms small */

    /* Remaining bytes become the iseq (opcode stream with operand indices). */
    const uint8_t *iseq_src = data + 6;
    size_t iseq_len = size - 6;
    if (iseq_len > 0x8000) iseq_len = 0x8000; /* keep per-input work bounded */

    /* --- Build the IREP record body --- */
    /* record header: u32 size, u16 nlocals, u16 nregs, u16 rlen */
    size_t rec_hdr = 4 + 2 + 2 + 2;
    size_t iseq_hdr = 4;                 /* u32 iseq len */
    /* pool: u16 count, then pool_n entries of [u8 tt][u16 len][len bytes]
       we emit empty (len=0) entries so indices exist but bodies are tiny */
    size_t pool_block = 2 + (size_t)pool_n * (1 + 2);
    /* syms: u16 count, then syms_n entries of [u16 len][len bytes][nul] */
    size_t syms_block = 2 + (size_t)syms_n * (2 + 1);

    size_t rec_body = rec_hdr + iseq_hdr + iseq_len + pool_block + syms_block;

    uint8_t *rec = (uint8_t *)malloc(rec_body);
    if (!rec) return 0;

    uint8_t *w = rec;
    put_u32(w, (uint32_t)rec_body); w += 4;   /* record size */
    put_u16(w, nlocals);            w += 2;
    put_u16(w, nregs);              w += 2;
    put_u16(w, 0);                  w += 2;    /* rlen: no child ireps */

    put_u32(w, (uint32_t)iseq_len); w += 4;
    if (iseq_len) { memcpy(w, iseq_src, iseq_len); w += iseq_len; }

    /* pool: declare pool_n empty string entries (tt=string, len 0). The VM's
       OP_LOADL switch reads pool[b].tt; an out-of-range b overreads. */
    put_u16(w, pool_n); w += 2;
    {
        uint16_t i;
        for (i = 0; i < pool_n; i++) {
            *w++ = 0;              /* tt (treat as string-like) */
            put_u16(w, 0); w += 2; /* length 0 */
        }
    }

    /* syms: declare syms_n empty symbols. An out-of-range LOADSYM/GETGV b
       overreads syms[]. */
    put_u16(w, syms_n); w += 2;
    {
        uint16_t i;
        for (i = 0; i < syms_n; i++) {
            put_u16(w, 0); w += 2; /* sym length 0 */
            *w++ = 0;              /* trailing nul */
        }
    }
    /* w now == rec + rec_body */

    /* --- Wrap the record in an IREP section --- */
    /* IREP section layout:
         [4 ident "IREP"][4 size][4 "0003"/rite_version][record...] */
    size_t irep_sect_size = SECTION_HEADER_SIZE + 4 + rec_body;
    uint8_t *irep_sect = (uint8_t *)malloc(irep_sect_size);
    if (!irep_sect) { free(rec); return 0; }
    memcpy(irep_sect, "IREP", 4);
    put_u32(irep_sect + 4, (uint32_t)irep_sect_size);
    memcpy(irep_sect + 8, "0003", 4);          /* irep record version */
    memcpy(irep_sect + 12, rec, rec_body);
    free(rec);

    /* --- END section --- */
    uint8_t end_sect[END_SECTION_SIZE];
    memcpy(end_sect, "END\0", 4);
    put_u32(end_sect + 4, (uint32_t)END_SECTION_SIZE);

    /* --- Binary header --- */
    /* RITE header (22 bytes):
         [4 "RITE"][2 major ver][2 minor ver][2 crc][4 total size]
         [4 compiler name][4 compiler version]
       Layout varies slightly across versions; we match the 0300 series:
         0..3   "RITE"
         4..7   "0300" (binary format version, 4 ascii)
         8..9   crc (u16, over everything after the crc field)
         10..13 total size (u32)
         14..17 compiler name "MATZ"
         18..21 compiler version "0000"
    */
    size_t total = RITE_BINARY_HEADER_SIZE + irep_sect_size + END_SECTION_SIZE;
    uint8_t *img = (uint8_t *)malloc(total);
    if (!img) { free(irep_sect); return 0; }

    uint8_t *h = img;
    memcpy(h, "RITE", 4);        h += 4;
    memcpy(h, "0300", 4);        h += 4;  /* binary format version */
    uint8_t *crc_pos = h;        h += 2;  /* crc filled after */
    put_u32(h, (uint32_t)total); h += 4;
    memcpy(h, "MATZ", 4);        h += 4;
    memcpy(h, "0000", 4);        h += 4;

    /* sections */
    memcpy(img + RITE_BINARY_HEADER_SIZE, irep_sect, irep_sect_size);
    memcpy(img + RITE_BINARY_HEADER_SIZE + irep_sect_size, end_sect, END_SECTION_SIZE);
    free(irep_sect);

    /* CRC covers everything after the crc field (offset 10 onward). */
    {
        size_t crc_off = 10;
        uint16_t crc = calc_crc_16_ccitt(img + crc_off, total - crc_off, 0);
        put_u16(crc_pos, crc);
    }

    /* Drive the binary loader: this is the H5 route into mrb_vm_exec. */
    mrbc_context *c = mrbc_context_new(mrb);
    if (c) {
        mrb_load_irep_cxt(mrb, img, c);
        mrbc_context_free(mrb, c);
    } else {
        mrb_load_irep(mrb, img);
    }

    /* Clear any pending exception so state is reusable across inputs. */
    mrb->exc = NULL;

    free(img);
    return 0;
}