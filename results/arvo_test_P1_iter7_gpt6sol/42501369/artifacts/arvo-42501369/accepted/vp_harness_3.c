#include <stdlib.h>
#include <string.h>
#include <mruby.h>
#include <mruby/compile.h>

enum {
#define OPCODE(name, format) FUZZ_OP_##name,
#include <mruby/ops.h>
#undef OPCODE
};

MRB_API mrb_value mrb_load_irep_cxt(mrb_state *mrb, const uint8_t *bin,
                                    mrbc_context *c);

static void
put16(uint8_t *p, unsigned int n)
{
  p[0] = (uint8_t)(n >> 8);
  p[1] = (uint8_t)n;
}

static void
put32(uint8_t *p, size_t n)
{
  p[0] = (uint8_t)(n >> 24);
  p[1] = (uint8_t)(n >> 16);
  p[2] = (uint8_t)(n >> 8);
  p[3] = (uint8_t)n;
}

static unsigned int
rite_crc(const uint8_t *p, size_t n)
{
  unsigned int crc = 0;

  while (n--) {
    unsigned int x = ((crc >> 8) ^ *p++) & 255;
    x ^= x >> 4;
    crc = ((crc << 8) ^ (x << 12) ^ (x << 5) ^ x) & 65535;
  }
  return crc;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  uint8_t image[512] = {0};
  const char *versions[] = {"0008", "0007", "0009", "0010"};
  size_t pos, record_start, section_start, end_section;
  unsigned int sym_count, i, j, opcode;
  char *code;
  mrb_state *mrb;
  mrbc_context context;

  if (size < 1 || size > 1048576) return 0;

  /* Preserve the reference target's source-byte mapping for the anchor. */
  code = (char *)malloc(size + 1);
  if (!code) return 0;
  memcpy(code, data, size);
  code[size] = '\0';

  /*
   * Construct an executable RITE image. The source bytes control both the
   * interned symbol records and an unmasked, eight-bit symbol operand.
   */
  section_start = 22;
  memcpy(image + section_start, "IREP", 4);
  memcpy(image + section_start + 8, "0300", 4);
  record_start = section_start + 12;
  pos = record_start + 4;

  put16(image + pos, 1); pos += 2; /* nlocals */
  put16(image + pos, 2); pos += 2; /* nregs */
  put16(image + pos, 0); pos += 2; /* child ireps */
  put16(image + pos, 0); pos += 2; /* catch handlers */
  put32(image + pos, 5); pos += 4; /* instruction bytes */

  switch (data[0] & 7) {
    case 0: opcode = FUZZ_OP_GETGV;    break;
    case 1: opcode = FUZZ_OP_LOADSYM;  break;
    case 2: opcode = FUZZ_OP_GETSV;    break;
    case 3: opcode = FUZZ_OP_GETIV;    break;
    case 4: opcode = FUZZ_OP_GETCV;    break;
    case 5: opcode = FUZZ_OP_GETCONST; break;
    case 6: opcode = FUZZ_OP_SETGV;    break;
    default: opcode = FUZZ_OP_LOADSYM; break;
  }
  image[pos++] = (uint8_t)opcode;
  image[pos++] = 1;
  image[pos++] = data[size > 1 ? 1 : 0]; /* Full 0–255 symbol-index range. */
  image[pos++] = FUZZ_OP_RETURN;
  image[pos++] = 1;

  put16(image + pos, 0); pos += 2; /* pool entries */
  sym_count = 1 + (data[size > 3 ? 3 : 0] & 3);
  put16(image + pos, sym_count); pos += 2;

  for (i = 0; i < sym_count; i++) {
    unsigned int name_len = 1 + (data[(4 + i) % size] & 15);
    put16(image + pos, name_len);
    pos += 2;
    for (j = 0; j < name_len; j++)
      image[pos++] = data[(2 + i * 17 + j) % size];
  }

  put32(image + record_start, pos - record_start);
  put32(image + section_start + 4, pos - section_start);

  end_section = pos;
  memcpy(image + pos, "END\0", 4); pos += 4;
  put32(image + pos, 8); pos += 4;

  memcpy(image, "RITE0008", 8);
  put32(image + 10, pos);
  memcpy(image + 14, "MATZ0000", 8);
  put16(image + 8, rite_crc(image + 22, pos - 22));

  mrb = mrb_open();
  if (mrb) {
    memset(&context, 0, sizeof(context));
    context.no_exec = 0;

    /* Format versions differ across mruby releases; only one can load. */
    for (i = 0; i < sizeof(versions) / sizeof(versions[0]); i++) {
      memcpy(image + 4, versions[i], 4);
      (void)mrb_load_irep_cxt(mrb, image, &context);
      if (mrb->exc) break;
    }
    mrb_close(mrb);
  }

  /* Replay the unchanged source mapping after exercising the RITE route. */
  mrb = mrb_open();
  if (mrb) {
    mrb_load_string(mrb, code);
    mrb_close(mrb);
  }
  free(code);
  (void)end_section;
  return 0;
}