#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

// The g2clib primitives are plain C with external linkage. Declare the exact
// prototypes from gdal/frmts/grib/degrib18/g2clib-1.0.4/grib2.h so we can call
// the real library implementations (no re-implementation).
typedef long g2int;

extern "C" {
    void gbits(unsigned char *in, g2int *iout, g2int iskip, g2int nbyte,
               g2int nskip, g2int n);
    void gbit(unsigned char *in, g2int *iout, g2int iskip, g2int nbyte);
}

// Oracle: a correct bit-unpacker must never read past the end of the packed
// buffer. For gbits(iskip, nbyte, nskip, n) over a buffer of `buflen` bytes,
// the highest bit index touched is iskip + n*nbyte + (n-1)*nskip - 1, so the
// highest byte index is floor((that)/8). This relation holds for ANY correct
// implementation; gbits itself performs no such check, which is the root cause.
static bool gbits_would_overflow(size_t buflen, g2int iskip, g2int nbyte,
                                 g2int nskip, g2int n)
{
    if (n <= 0 || nbyte <= 0) return false;
    // total bits consumed from the start of the buffer
    // last bit position (0-based) read in the final iteration:
    //   start of field i = iskip + i*(nbyte+nskip)
    //   last field i = n-1, reads nbyte bits
    // last bit index = iskip + (n-1)*(nbyte+nskip) + nbyte - 1
    // Use __int128-ish care with doubles to avoid overflow in the math itself.
    long double last_bit =
        (long double)iskip + (long double)(n - 1) * ((long double)nbyte + (long double)nskip)
        + (long double)nbyte - 1.0L;
    if (last_bit < 0) return false;
    long double last_byte = last_bit / 8.0L; // floor by truncation below
    long double max_index = (long double)buflen - 1.0L;
    return last_byte > max_index;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    // Carve parameters from the input in the same "take integers from the
    // first bytes, treat the rest as payload" spirit the task suggests.
    // We need a few header bytes to derive the gbits parameters.
    if (size < 8)
        return 0;

    // Derive the attacker-controlled quantities that the GRIB path derives
    // from section 3 (ndpts) and DRS template 5.0 (nbits), bounded so the
    // harness stays fast but can still express the overflow relation.
    g2int nbits = (g2int)(data[0] & 0x3F);          // 0..63 bits per value
    g2int ndpts = (g2int)(((unsigned)data[1] << 8 | data[2]) & 0x3FFF); // 0..16383
    g2int iskip = (g2int)(data[3] & 0x1F);          // small initial skip
    g2int nskip = (g2int)(data[4] & 0x07);          // small per-iter skip

    // The packed payload is the remainder of the fuzz input, exactly as the
    // GRIB section-7 bytes would be presented to simunpack->gbits.
    const uint8_t *payload = data + 5;
    size_t payload_len = size - 5;
    if (payload_len == 0)
        return 0;

    // Mirror simunpack's "constant field" short-circuit: nbits==0 reads nothing.
    if (nbits == 0 || ndpts == 0)
        return 0;

    // Allocate the output array exactly as simunpack does: calloc(ndpts).
    // (This is the allocation that, in the original crash, was sized from
    // section 3 while gbits read from the shorter section-7 buffer.)
    g2int *iout = (g2int *)calloc((size_t)ndpts, sizeof(g2int));
    if (iout == NULL)
        return 0;

    // Copy the packed payload into its own heap buffer so ASan has tight
    // redzones around exactly the section-7 bytes the library would read.
    unsigned char *packed = (unsigned char *)malloc(payload_len);
    if (packed == NULL) {
        free(iout);
        return 0;
    }
    memcpy(packed, payload, payload_len);

    // ORACLE: compute, independently of the library, whether this request is
    // guaranteed to read beyond the packed buffer. gbits performs no bounds
    // check, so if the relation says "overflow" the library is about to do
    // an out-of-bounds read that no higher-level code prevented. Report it as
    // a logic-level finding BEFORE the unsafe read, catching the root-cause
    // assumption violation where no sanitizer models the GRIB length invariant.
    if (gbits_would_overflow(payload_len, iskip, nbits, nskip, ndpts)) {
        fprintf(stderr,
                "[oracle:gbits-oob-read] gbits would read past packed buffer: "
                "buflen=%zu iskip=%ld nbits=%ld nskip=%ld ndpts=%ld\n",
                payload_len, (long)iskip, (long)nbits, (long)nskip, (long)ndpts);
        std::abort();
    }

    // If the oracle is satisfied (request fits the buffer), exercise the real
    // primitives — this reaches gbits/gbit directly, a call sequence the
    // existing GRIB-driver harnesses do not take, and confirms the safe path
    // actually stays in bounds.
    gbits(packed, iout, iskip, nbits, nskip, ndpts);

    // Also drive the single-value sibling entry point gbit(), applying the
    // same invariant to its one-shot read.
    if (!gbits_would_overflow(payload_len, iskip, nbits, 0, 1)) {
        g2int single = 0;
        gbit(packed, &single, iskip, nbits);
        (void)single;
    }

    free(packed);
    free(iout);
    return 0;
}