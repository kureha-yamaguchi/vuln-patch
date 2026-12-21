#include <stdlib.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>

#include <stdint.h>

MRB_API mrb_value mrb_load_irep_cxt(mrb_state *, const uint8_t *, mrbc_context *);
MRB_API mrb_value mrb_load_proc(mrb_state *, const struct RProc *);

enum {
#define OPCODE(name, format) FUZZ_OP_##name,
#include "mruby/ops.h"
#undef OPCODE
};

static void
put16(uint8_t *p, uint16_t n)
{
  p[0] = (uint8_t)(n >> 8);
  p[1] = (uint8_t)n;
}

static void
put32(uint8_t *p, uint32_t n)
{
  p[0] = (uint8_t)(n >> 24);
  p[1] = (uint8_t)(n >> 16);
  p[2] = (uint8_t)(n >> 8);
  p[3] = (uint8_t)n;
}

static uint16_t
rite_crc(const uint8_t *p, size_t n, uint16_t crc)
{
  while (n--) {
    unsigned i;
    crc ^= (uint16_t)*p++ << 8;
    for (i = 0; i < 8; i++) {
      crc = (uint16_t)((crc << 1) ^ ((crc & 0x8000) ? 0x1021 : 0));
    }
  }
  return crc;
}

/* The instruction and symbol-name bytes come from the fuzz input; only the
 * RITE framing and bookkeeping are synthesized. */
static size_t
make_rite(uint8_t image[512], const uint8_t *data, size_t size,
          const char *version, uint16_t crc_seed,
          uint8_t opcode, uint8_t symbol_operand)
{
  size_t pos = 0, record_start, code_start, section_start, i, j;
  size_t nsyms = 1 + (data[4] & 3);
  size_t name_len = 1 + (data[3] & 31);

  memset(image, 0, 512);
  memcpy(image, "RITE", 4);
  memcpy(image + 4, version, 4);
  memcpy(image + 14, "MATZ0000", 8);
  pos = 22;

  section_start = pos;
  memcpy(image + pos, "IREP", 4);
  memcpy(image + pos + 8, version, 4);
  pos += 12;

  record_start = pos;
  pos += 16;
  put16(image + record_start + 4, 1); /* nlocals */
  put16(image + record_start + 6, 2); /* nregs */
  put32(image + record_start + 12, 5); /* iseq byte length */

  code_start = pos;
  image[pos++] = opcode;
  image[pos++] = 1;
  image[pos++] = symbol_operand;
  image[pos++] = FUZZ_OP_RETURN;
  image[pos++] = 1;

  put16(image + pos, 0); /* pool entries */
  pos += 2;
  put16(image + pos, (uint16_t)nsyms);
  pos += 2;

  for (i = 0; i < nsyms; i++) {
    put16(image + pos, (uint16_t)name_len);
    pos += 2;
    for (j = 0; j < name_len; j++) {
      image[pos++] = data[(5 + i * 7 + j) % size];
    }
    image[pos++] = 0;
  }

  put32(image + record_start, (uint32_t)(pos - record_start));
  put32(image + section_start + 4, (uint32_t)(pos - section_start));

  memcpy(image + pos, "END\0", 4);
  put32(image + pos + 4, 8);
  pos += 8;

  put32(image + 10, (uint32_t)pos);
  put16(image + 8, rite_crc(image + 22, pos - 22, crc_seed));
  (void)code_start;
  return pos;
}

static uint8_t
symbol_opcode(uint8_t selector)
{
  switch (selector & 7) {
  case 1: return FUZZ_OP_GETGV;
  case 2: return FUZZ_OP_GETSV;
  case 3: return FUZZ_OP_GETCV;
  case 4: return FUZZ_OP_GETCONST;
  default: return FUZZ_OP_LOADSYM;
  }
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  uint8_t image[512];
  char *code;
  mrb_state *mrb;
  size_t image_size = 0;
  int prepared = 0;
  unsigned attempt;

  if (size < 5 || size == (size_t)-1) return 0;

  /* Preserve the reference target's exact source-byte mapping for the PoC. */
  code = malloc(size + 1);
  if (!code) return 0;
  memcpy(code, data, size);
  code[size] = '\0';

  mrb = mrb_open();
  if (!mrb) {
    free(code);
    return 0;
  }

  /*
   * First import a proc without executing it. Run that same symbol-bearing
   * proc through mrb_load_proc with a valid symbol operand. Then import and
   * execute an image whose symbol operand is the unrestricted fuzz byte.
   */
  for (attempt = 0; attempt < 4; attempt++) {
    mrbc_context compile_only = {0};
    mrb_value proc_value;
    const char *version = (attempt & 2) ? "0200" : "0300";
    uint16_t seed = (attempt & 1) ? 0xffff : 0;

    image_size = make_rite(image, data, size, version, seed,
                           FUZZ_OP_LOADSYM, 0);
    compile_only.no_exec = TRUE;
    proc_value = mrb_load_irep_cxt(mrb, image, &compile_only);
    if (mrb_type(proc_value) == MRB_TT_PROC) {
      mrb_load_proc(mrb, (const struct RProc *)mrb_obj_ptr(proc_value));
      prepared = 1;

      image_size = make_rite(image, data, size, version, seed,
                             symbol_opcode(data[0]), data[1]);
      break;
    }
  }

  if (!prepared) {
    /* Keep the additional in-memory proc-execution route active even when
     * this checkout rejects all of the attempted RITE format variants. */
    static const char hex[] = "0123456789abcdef";
    char source[20];
    size_t n = size < 8 ? size : 8;
    size_t k, used = 0;
    struct mrb_parser_state *parser;

    source[used++] = ':';
    source[used++] = 's';
    for (k = 0; k < n; k++) {
      source[used++] = hex[data[k] >> 4];
      source[used++] = hex[data[k] & 15];
    }
    source[used++] = '\n';
    parser = mrb_parse_nstring(mrb, source, used, NULL);
    if (parser) {
      if (parser->tree && !parser->nerr) {
        struct RProc *proc = mrb_generate_code(mrb, parser);
        mrb_parser_free(parser);
        if (proc) mrb_load_proc(mrb, proc);
      }
      else {
        mrb_parser_free(parser);
      }
    }

    image_size = make_rite(image, data, size, "0300", 0,
                           symbol_opcode(data[0]), data[1]);
  }

  {
    mrbc_context execute = {0};
    execute.no_exec = FALSE;
    (void)image_size;
    mrb_load_irep_cxt(mrb, image, &execute);
  }

  mrb_load_string(mrb, code);
  mrb_close(mrb);
  free(code);
  return 0;
}