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

/* H10: drive an R2000 (AC1015) DWG with a CLASSES-shaped header through
 * dwg_decode so the R13+ teardown path (dwg_free_header_vars,
 * dwg_free_variable_type) is exercised, then a SINGLE dwg_free.
 *
 * We never call dwg_free twice ourselves; the sibling double-free, if
 * present, is produced inside the library's own dwg_new_ref error path
 * that calls dwg_free(dwg) and returns, after which our one external
 * dwg_free runs on an already-torn-down document.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 3)
        return 0;

    /* ANCHOR: keep the reference harness's byte-to-API mapping.
       The library detects input by the first bytes; PoC starts "AC..". */
    if (data[0] == 'A' && data[1] == 'C')
      {
        Dwg_Data dwg;
        Bit_Chain dat = { NULL, 0, 0, 0, 0 };

        memset (&dwg, 0, sizeof (dwg));
        dat.chain = (unsigned char *)data;
        dat.size = size;

        /* exactly like the reference harness: decode, then exactly one free */
        if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
          {
            dwg_free (&dwg);
            return 0;
          }
        dwg_free (&dwg);
        return 0;
      }

    /* EXPLORE (H10): build an AC1015 / R2000 container so the fuzzer starts
       inside the R13+ dialect. We splice a fixed magic + the fuzz bytes
       into the fields that select the CLASSES section and object handles,
       giving the library's R2000 decoder a document whose later
       dwg_add_handleref / dwg_new_ref may fail and internally dwg_free,
       after which our single external dwg_free re-enters the same teardown
       (dwg_free_header_vars, dwg_free_variable_type). */
    {
        Dwg_Data dwg;
        Bit_Chain dat = { NULL, 0, 0, 0, 0 };
        size_t hdrlen = 128;
        size_t total = hdrlen + size;
        unsigned char *buf = (unsigned char *)malloc (total + 1);
        if (!buf)
            return 0;

        memset (buf, 0, total + 1);

        /* R2000 magic: "AC1015" + NUL padding (6 + NUL + ...). */
        memcpy (buf, "AC1015", 6);
        buf[6] = 0x00;

        /* Classic DWG header locator region: leave zeros for most, but
           carve a few controlling fields from the fuzz bytes so the
           CLASSES section locator and handle counts come from the fuzzer
           rather than a fixed safe value. These are the fields the
           decoder reads to size the class table and object handles. */
        /* codepage / maintenance / other small fields */
        if (size >= 1) buf[13] = data[0];
        if (size >= 2) buf[14] = data[1];
        if (size >= 4)
          {
            /* section-locator count at offset ~0x15 in classic DWG header;
               give the fuzzer the full range (no clamp) */
            buf[0x15] = data[2];
            buf[0x16] = data[3];
          }
        if (size >= 8)
          {
            /* first section-locator address/size, which the R2000 decoder
               follows to the CLASSES/header-vars sections */
            buf[0x18] = data[4];
            buf[0x19] = data[5];
            buf[0x1a] = data[6];
            buf[0x1b] = data[7];
          }

        /* append the full fuzz payload as the section body: this is where
           the class sentinel, class records (number >= 500) and object
           data live, all owned by the fuzzer */
        memcpy (buf + hdrlen, data, size);

        memset (&dwg, 0, sizeof (dwg));
        dat.chain = buf;
        dat.size = total;

        /* single decode, single free — never double-free from the harness */
        if (dwg_decode (&dat, &dwg) >= DWG_ERR_CRITICAL)
          {
            dwg_free (&dwg);
            free (buf);
            return 0;
          }
        dwg_free (&dwg);
        free (buf);
    }

    return 0;
}