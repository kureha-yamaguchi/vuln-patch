#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <dwg.h>
#include "common.h"
#include "decode.h"
#include "encode.h"
#include "bits.h"

/*
 * H7: bit_read_BE  (parallel caller of bit_read_B)
 *
 * Route: build an R2000 (AC1015) DWG container in-memory, truncate it so a
 * BE-typed field (extrusion normal) in the header-variables / object stream
 * sits at EOF. dwg_decode -> decode_R13_R2000 -> dwg_decode_header_variables
 * walks header_variables.spec, which for R2000+ reads BE (extrusion) fields.
 * bit_read_BE, when from_version >= R_2000, reads a single control bit via
 * bit_read_B at the current cursor WITHOUT its own bound check. If that
 * cursor lands on byte==size the same off-by-one over-read occurs.
 *
 * NEW ROUTE vs. the accepted set: this harness exercises bit_read_BE
 * directly (an isolated BE field read at EOF) as a standalone probe, and it
 * adds a metamorphic oracle around bit_read_BE: for a non-R2000 version the
 * control-bit shortcut must NOT be taken, so a from_version>=R_2000 BE read
 * of a true "1" control bit must produce the canonical (0,0,1) normal.
 *
 * Anchor: the (data,size) bytes are still fed to dwg_decode the same way the
 * reference harness does, so the recorded PoC remains a valid seed.
 */

static int inited = 0;

/* Minimal R2000 magic/version prefix the decoder requires. */
static const unsigned char R2000_MAGIC[6] = { 'A','C','1','0','1','5' };

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (!inited)
      {
        /* nothing global to init for libredwg decode; keep it cheap */
        inited = 1;
      }

    /* ---- Direct probe of bit_read_BE at EOF (new route, no dwg_decode) ---- */
    /* Carve a small bit chain from the fuzz input and drive bit_read_BE so
       its initial control bit (and any following BDs) land at / past EOF. */
    if (size >= 4)
      {
        /* First byte selects the starting bit offset (0..7),
           second byte selects how many bytes the chain exposes relative
           to the payload so the cursor can straddle EOF. */
        unsigned startbit = data[0] & 0x7;
        unsigned chainlen = (data[1] % (unsigned)(size - 2)) ;
        if (chainlen == 0)
          chainlen = 1;

        /* Build a tiny chain from the tail payload. */
        unsigned char *buf = (unsigned char *)malloc(chainlen);
        if (buf)
          {
            memcpy(buf, data + 2, chainlen);

            Bit_Chain be = { NULL, 0, 0, 0, 0 };
            be.chain = buf;
            be.size = chainlen;
            be.byte = 0;
            be.bit = startbit;
            be.from_version = R_2000;   /* take the control-bit branch */
            be.version = R_2000;

            double x = 1.0, y = 1.0, z = 1.0;
            /* This is the parallel site: bit_read_BE calls bit_read_B with
               from_version >= R_2000 and no own bound check. Letting the
               cursor sit near EOF reproduces the off-by-one over-read. */
            bit_read_BE(&be, &x, &y, &z);

            /* Oracle: when the BE control bit is a true "1", the normal must
               be exactly (0,0,1). Any correct implementation guarantees this.
               Only check when we did not overrun (byte still within chain). */
            if (be.byte <= be.size)
              {
                /* Reconstruct whether the control bit at (startbit) was set. */
                if (chainlen > 0)
                  {
                    unsigned char first = buf[0];
                    int ctrl = (first & (0x80 >> startbit)) >> (7 - startbit);
                    if (ctrl)
                      {
                        if (!(x == 0.0 && y == 0.0 && z == 1.0))
                          {
                            fprintf(stderr,
                              "[oracle:be_normal] control bit set but normal "
                              "!= (0,0,1): (%g,%g,%g)\n", x, y, z);
                            abort();
                          }
                      }
                  }
              }
            free(buf);
          }
      }

    /* ---- Anchored route: feed (data,size) to dwg_decode as the ref does ---- */
    /* We splice a valid R2000 magic over the first 6 bytes so the decoder
       commits to the R13-R2000 branch (and thus header_variables.spec with
       its BE/extrusion fields) even if the fuzzer mutated the magic away.
       The rest of the bytes (including the section locator at 0x15 and the
       header-vars region) stay fuzzer-owned and truncation-prone. */
    if (size < 58)
      return 0;

    unsigned char *copy = (unsigned char *)malloc(size);
    if (!copy)
      return 0;
    memcpy(copy, data, size);
    memcpy(copy, R2000_MAGIC, 6);

    Dwg_Data dwg;
    memset(&dwg, 0, sizeof(dwg));

    Bit_Chain dat = { NULL, 0, 0, 0, 0 };
    dat.chain = copy;
    dat.size = size;
    dat.byte = 0;
    dat.bit = 0;

    (void)dwg_decode(&dat, &dwg);

    dwg_free(&dwg);
    free(copy);
    return 0;
}