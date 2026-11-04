#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "lcms2.h"

/* H2: WriteSeqID — reach the save-time position-table writer via the
 * cmsSaveProfileToStream route (open_memstream backed FILE*), a path no
 * accepted harness drives. We open the (possibly malformed) profile from
 * memory, force a profileSequenceId-style round trip on save, and add a
 * metamorphic version-stability oracle.
 *
 * The ProfileSequenceId tag's stored cmsSEQ->n count drives the save-time
 * loop; the fuzzer owns the record bytes, so saving walks the seq[] array
 * using the trusted count. */

static void init_once(void) {
    static int done = 0;
    if (!done) {
        cmsSetLogErrorHandler(NULL);
        done = 1;
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 128)
        return 0;

    init_once();

    /* Anchor: same bytes-to-API mapping as the reference harness, but via
     * the in-memory open path (fast, no temp files). The recorded PoC is a
     * raw ICC profile blob; pass it through unmodified. */
    cmsHPROFILE hProfile = cmsOpenProfileFromMem(data, (cmsUInt32Number)size);
    if (!hProfile)
        return 0;

    /* Capture the version before any save; after a successful round trip the
     * version must remain identical (metamorphic stability oracle). */
    cmsFloat64Number ver_before = cmsGetProfileVersion(hProfile);

    /* ROUTE: cmsSaveProfileToStream — drives SaveTags -> ...
     * Type_ProfileSequenceId_Write -> WritePositionTable -> WriteSeqID,
     * using an open_memstream-backed FILE* so no disk I/O is involved. */
    char *buf = NULL;
    size_t buflen = 0;
    FILE *ms = open_memstream(&buf, &buflen);
    if (ms) {
        cmsBool ok = cmsSaveProfileToStream(hProfile, ms);
        fclose(ms);

        if (ok && buf && buflen > 0) {
            /* Metamorphic / idempotence: re-open the just-saved profile and
             * re-save it. A correct implementation produces a profile whose
             * version matches the original and which can be saved again with
             * the same version. If the first save silently corrupted the
             * sequence structure (the root cause), a re-parse+re-save will
             * disagree on version or fail to re-save a profile we just
             * produced. */
            cmsHPROFILE hRe = cmsOpenProfileFromMem(buf, (cmsUInt32Number)buflen);
            if (hRe) {
                cmsFloat64Number ver_after = cmsGetProfileVersion(hRe);

                if (ver_before == ver_before /* not NaN */ &&
                    ver_after == ver_after) {
                    /* Only flag genuine disagreement, not library rejection. */
                    if (ver_before != ver_after) {
                        fprintf(stderr,
                            "[oracle:version-roundtrip] profile version changed "
                            "across save: before=%f after=%f\n",
                            ver_before, ver_after);
                        abort();
                    }
                }

                /* Second-pass save of the regenerated profile: a profile we
                 * emitted must be re-emittable. */
                char *buf2 = NULL;
                size_t buflen2 = 0;
                FILE *ms2 = open_memstream(&buf2, &buflen2);
                if (ms2) {
                    cmsBool ok2 = cmsSaveProfileToStream(hRe, ms2);
                    fclose(ms2);
                    if (!ok2) {
                        /* Idempotence violation: we successfully saved once
                         * but cannot save the result. Not a sanitizer-visible
                         * fault; report it explicitly. */
                        fprintf(stderr,
                            "[oracle:resave] profile saved once but re-save "
                            "of regenerated profile failed\n");
                        abort();
                    }
                    free(buf2);
                }

                cmsCloseProfile(hRe);
            }
        }

        free(buf);
    }

    cmsCloseProfile(hProfile);
    return 0;
}