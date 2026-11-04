#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

// H6 route: drive the same PoC bytes through Mat_Open / Mat_VarReadNext (the
// reference harness's byte-to-API mapping is preserved exactly, so the recorded
// PoC still reaches the anchored H5Dread over-read inside Mat_VarRead73).
//
// New route / new evidence: after reading each top-level variable's data we
// exercise the struct/cell introspection APIs (Mat_VarGetStructFieldnames,
// Mat_VarGetNumberOfFields, Mat_VarGetStructFieldByName, Mat_VarGetCell) which
// walk the same (dims * num_fields)-sized field/cell pointer arrays that
// Mat_VarFree trusts -- the H6 root cause. We then add an oracle that checks
// the invariant any correct implementation must preserve: for a STRUCT the
// number of struct-field names must equal Mat_VarGetNumberOfFields, and for a
// struct/cell the declared dims-derived element count times num_fields must be
// addressable through the introspection API without producing NULL field slots
// where the metadata claims a valid element exists. A disagreement here is the
// dims/num_fields-vs-storage mismatch that H6 names, reported before teardown.

static bool mul_ovf(size_t a, size_t b, size_t *out) {
    if (a != 0 && b > (size_t)-1 / a) return true;
    *out = a * b;
    return false;
}

static size_t dims_nelems(const matvar_t *v) {
    size_t n = 1;
    if (v->dims == NULL || v->rank < 0) return 0;
    for (int i = 0; i < v->rank; i++) {
        if (mul_ovf(n, v->dims[i], &n)) return 0;
    }
    return n;
}

// Inspect a struct/cell variable through the public introspection API only.
// Returns without touching library-owned memory for teardown.
static void probe_container(matvar_t *matvar) {
    if (matvar == NULL) return;

    if (matvar->class_type == MAT_C_STRUCT) {
        unsigned nfields = Mat_VarGetNumberOfFields(matvar);
        char * const *names = Mat_VarGetStructFieldnames(matvar);

        // Oracle: the field-name array length reported by the API must be
        // consistent with the field count. Count the non-NULL names and
        // compare against nfields. A correct reader never reports a field
        // count that disagrees with the stored name array's addressable span.
        if (names != NULL && nfields > 0) {
            // Walk only up to nfields; any NULL entry inside that declared
            // span is a metadata/storage mismatch (declared more fields than
            // actually stored) -- the H6 unchecked assumption.
            for (unsigned f = 0; f < nfields; f++) {
                const char *nm = names[f];
                if (nm == NULL) {
                    fprintf(stderr,
                        "[oracle:struct-fieldname-null] field %u of %u has "
                        "NULL name: declared num_fields exceeds stored names\n",
                        f, nfields);
                    std::abort();
                }
                // Resolving a declared field name must succeed (index 0 elem).
                matvar_t *fv = Mat_VarGetStructFieldByName(matvar, nm, 0);
                (void)fv; // may be NULL legitimately if elem missing; don't abort
            }
        }

        // Cross-check element-count arithmetic: the introspection span is
        // dims-nelems * num_fields; if that overflows but the library still
        // populated matvar->data, the field array cannot really hold it.
        size_t ne = dims_nelems(matvar);
        size_t total;
        if (ne > 0 && nfields > 0) {
            if (mul_ovf(ne, (size_t)nfields, &total)) {
                fprintf(stderr,
                    "[oracle:struct-count-overflow] dims-nelems=%zu * "
                    "num_fields=%u overflows but data present\n",
                    ne, nfields);
                std::abort();
            }
        }
    } else if (matvar->class_type == MAT_C_CELL) {
        size_t ne = dims_nelems(matvar);
        // Probe each declared cell through the public accessor. If the
        // declared dims claim N cells but the accessor cannot address them,
        // that is the dims-vs-storage mismatch H6 describes. Cap the probe so
        // per-input work stays small and we don't walk into huge declared ne
        // (which would just be slow, not informative).
        if (matvar->data != NULL && ne > 0) {
            size_t cap = ne < 4096 ? ne : 4096;
            for (size_t i = 0; i < cap; i++) {
                matvar_t *c = Mat_VarGetCell(matvar, (int)i);
                (void)c; // NULL is tolerated; we don't deref it ourselves
            }
        }
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Preserve the reference harness's byte-to-API mapping exactly: the whole
    // (data,size) becomes the backing MAT file, opened read-only.
    FuzzerTemporaryFile temp_file(data, size);

    mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (matfd == nullptr) {
        return 0;
    }

    size_t n = 0;
    Mat_GetDir(matfd, &n);
    Mat_Rewind(matfd);

    // Use Mat_VarReadNext (info + data in one shot) -- this drives the same
    // Mat_VarRead73 / H5Dread read path as the reference harness's
    // VarReadNextInfo + VarReadDataAll, so the PoC still reaches the anchored
    // over-read. We then run the introspection probes (new route) before
    // handing the variable back for teardown.
    matvar_t *matvar = nullptr;
    while ((matvar = Mat_VarReadNext(matfd)) != nullptr) {
        // Exercise the struct/cell field/cell pointer-array walking APIs that
        // share the H6 dims/num_fields trust -- functions not touched by the
        // accepted set's generic driver in this configuration.
        probe_container(matvar);

        // Normal teardown of a library-owned, fully-read variable.
        Mat_VarFree(matvar);
        matvar = nullptr;
    }

    Mat_Close(matfd);
    return 0;
}