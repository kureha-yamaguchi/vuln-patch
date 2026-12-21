#include <stdlib.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>
#include <mruby/dump.h>
#include <mruby/opcode.h>
#include <stdint.h>

/* RITE integers and instruction operands are big-endian. */
static void
put16(uint8_t *p, uint16_t v)
{
  p[0] = (uint8_t)(v >> 8);
  p[1] = (uint8_t)v;
}

static void
put32(uint8_t *p, uint32_t v)
{
  p[0] = (uint8_t)(v >> 24);
  p[1] = (uint8_t)(v >> 16);
  p[2] = (uint8_t)(v >> 8);
  p[3] = (uint8_t)v;
}

static uint16_t
crc16(const uint8_t *p, size_t len, uint16_t crc)
{
  size_t i;
  for (i = 0; i < len; i++) {
    unsigned bit;
    crc ^= (uint16_t)p[i] << 8;
    for (bit = 0; bit < 8; bit++) {
      crc = (uint16_t)((crc << 1) ^ ((crc & 0x8000) ? 0x1021 : 0));
    }
  }
  return crc;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  uint8_t *bin;
  char *code;
  mrb_state *mrb;
  size_t pad, ilen, record_len, irep_len, bin_len, at, i;

  if (size < 4 || size > 1048576) return 0;

  /* Preserve the reference target's NUL-terminated source mapping. */
  code = malloc(size + 1);
  if (!code) return 0;
  memcpy(code, data, size);
  code[size] = '\0';

  pad = ((size_t)data[0] << 8) | data[1];
  ilen = pad + 7;                 /* NOPs, LOAD*, JMPIF, STOP */
  record_len = 18 + ilen;        /* record header, iseq, empty pools */
  irep_len = 8 + 4 + record_len; /* section header and VM version */
  bin_len = 22 + irep_len + 8;   /* binary header and END section */

  bin = malloc(bin_len);
  if (!bin) {
    free(code);
    return 0;
  }

  memset(bin, 0, bin_len);
  memcpy(bin, "RITE", 4);
  memcpy(bin + 4, RITE_BINARY_FORMAT_VER, 4);
  put32(bin + 10, (uint32_t)bin_len);
  memcpy(bin + 14, "MATZ0000", 8);

  at = 22;
  memcpy(bin + at, "IREP", 4);
  put32(bin + at + 4, (uint32_t)irep_len);
  at += 8;
#ifdef RITE_VM_VER
  memcpy(bin + at, RITE_VM_VER, 4);
#else
  memcpy(bin + at, RITE_BINARY_FORMAT_VER, 4);
#endif
  at += 4;

  put32(bin + at, (uint32_t)record_len);
  at += 4;
  put16(bin + at, 1); at += 2;   /* nlocals */
  put16(bin + at, 2); at += 2;   /* nregs: register 1 is the condition */
  put16(bin + at, 0); at += 2;   /* no child ireps */
  put32(bin + at, (uint32_t)ilen);
  at += 4;

  memset(bin + at, OP_NOP, pad);
  at += pad;

  /*
   * The recorded seed has an odd first byte, so its branch is not taken
   * and it still reaches mrb_load_string. Mutating that byte makes the
   * VM follow the full, unmasked signed 16-bit displacement. The first
   * two bytes independently control how much valid code precedes it.
   */
  bin[at++] = (data[0] & 1) ? OP_LOADNIL : OP_LOADT;
  bin[at++] = 1;
  bin[at++] = OP_JMPIF;
  bin[at++] = 1;
  bin[at++] = data[2];
  bin[at++] = data[3];
  bin[at++] = OP_STOP;

  put16(bin + at, 0); at += 2;   /* empty literal pool */
  put16(bin + at, 0); at += 2;   /* empty symbol table */
  memcpy(bin + at, "END\0", 4);
  put32(bin + at + 4, 8);

  mrb = mrb_open();
  if (mrb) {
    mrbc_context c;
    mrb_value loaded;
    static const size_t crc_starts[] = { 22, 10, 14 };
    unsigned attempt;

    memset(&c, 0, sizeof(c));
    c.no_exec = 1;

    /* Accept the checksum convention used by the checkout's RITE reader. */
    for (attempt = 0; attempt < 6; attempt++) {
      size_t start = crc_starts[attempt / 2];
      uint16_t seed = (attempt & 1) ? 0xffff : 0;
      put16(bin + 8, crc16(bin + start, bin_len - start, seed));

      loaded = mrb_load_irep_cxt(mrb, bin, &c);
      if (mrb_type(loaded) == MRB_TT_PROC) {
        struct RProc *proc = (struct RProc *)mrb_obj_ptr(loaded);
        mrb_load_proc(mrb, proc);
        break;
      }
      mrb->exc = NULL;
    }

    mrb->exc = NULL;
    mrb_load_string(mrb, code);
    mrb_close(mrb);
  }

  free(bin);
  free(code);
  return 0;
}