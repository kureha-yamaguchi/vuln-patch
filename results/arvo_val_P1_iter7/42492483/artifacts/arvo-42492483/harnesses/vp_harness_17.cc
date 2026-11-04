#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>
#include "fuzzer_temp_file.h"
#include "matio.h"

#include <cstdio>
#include <cstring>

// Build a MAT4 (level-4) container in the harness so the fuzzer starts inside
// the MAT4 dialect, driving ReadData -> Mat_VarRead4. The controlling fields
// (mrows / ncols) are carved directly from the fuzz bytes and given the full
// range, so the declared dimensions can disagree with the actual data payload
// stored in the file -- the same "trust dims vs. backing storage size"
// assumption the HDF5 crash stems from, but in the parallel MAT4 reader.
//
// We still preserve the reference harness's byte-to-API mapping for the
// recorded PoC: if the input already looks like a MATLAB binary (MAT 7.3 /
// MAT5 signature), we hand (data,size) straight to Mat_Open unchanged so the
// seed PoC reaches its original path. Only when the input is NOT already a
// recognizable MAT file do we synthesize a MAT4 header around the fuzz bytes.

static uint32_t read_u32(const uint8_t *p) {
    uint32_t v;
    std::memcpy(&v, p, sizeof(v));
    return v;
}

// Determine whether the raw bytes already carry a MATLAB file signature.
static bool looks_like_matlab(const uint8_t *data, size_t size) {
    if (size >= 4 && std::memcmp(data, "MATL", 4) == 0)
        return true; // "MATLAB ..." header (MAT5 / MAT7.3)
    return false;
}

// Construct a level-4 (MAT4) file image. MAT4 Fmatrix header is 5 int32s:
//   type, mrows, ncols, imagf, namelen
// followed by the (namelen) name bytes (NUL terminated) and the data payload.
// The "type" field's digits select byte order / numeric format / matrix class.
// We force a little-endian, full (dense) numeric-double matrix: type == 0.
static void build_mat4(std::vector<uint8_t> &out,
                       const uint8_t *data, size_t size) {
    // Carve controlling fields from the first bytes.
    uint32_t mrows = 1, ncols = 1, imagf = 0;
    size_t off = 0;
    if (size >= 4) { mrows = read_u32(data + 0); off = 4; }
    if (size >= 8) { ncols = read_u32(data + 4); off = 8; }
    if (size >= 12) { imagf = read_u32(data + 8) & 1u; off = 12; }

    // Clamp only to avoid insane allocation (SafeMulDims/SafeMul handle real
    // overflow); keep the values large enough to exceed the tiny payload so the
    // declared dims disagree with the backing data, but bounded so the harness
    // stays fast and doesn't OOM on its own.
    mrows &= 0xFFFF;
    ncols &= 0xFFFF;

    const char *name = "x";
    uint32_t namelen = 2; // includes NUL terminator

    int32_t type = 0;   // native LE, double, full, numeric
    int32_t hdr[5];
    hdr[0] = type;
    hdr[1] = (int32_t)mrows;
    hdr[2] = (int32_t)ncols;
    hdr[3] = (int32_t)imagf;
    hdr[4] = (int32_t)namelen;

    out.insert(out.end(), (uint8_t *)hdr, (uint8_t *)hdr + sizeof(hdr));
    out.insert(out.end(), name, name + namelen);

    // Append the remaining fuzz bytes as the data payload. This is deliberately
    // decoupled from mrows*ncols so the reader's declared element count does not
    // match the amount of data actually present in the file.
    if (off < size)
        out.insert(out.end(), data + off, data + size);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Library init is handled internally by matio on first use; no global
    // state needed here.

    std::vector<uint8_t> image;
    const uint8_t *file_data;
    size_t file_size;

    if (looks_like_matlab(data, size)) {
        // Anchor: feed the recorded PoC (and any MAT5/7.3 mutation) through the
        // exact same byte-to-API mapping as the reference harness.
        file_data = data;
        file_size = size;
    } else {
        // Explore: synthesize a MAT4 container so the fuzzer drives the parallel
        // Mat_VarRead4 reader and its dims-vs-payload trust assumption.
        build_mat4(image, data, size);
        file_data = image.data();
        file_size = image.size();
    }

    if (file_size == 0)
        return 0;

    FuzzerTemporaryFile temp_file(file_data, file_size);

    mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (matfd == nullptr)
        return 0;

    // Walk the directory of variable names (a public entry point not used by
    // the accepted set in this combination) and read each one explicitly by
    // name via Mat_VarRead -> ReadData -> Mat_VarRead4. This is a different
    // route into the region than the generic Mat_VarReadNextInfo loop.
    size_t ndir = 0;
    char **dir = Mat_GetDir(matfd, &ndir);

    if (dir != nullptr && ndir > 0) {
        for (size_t i = 0; i < ndir; i++) {
            if (dir[i] == nullptr)
                continue;

            matvar_t *matvar = Mat_VarRead(matfd, dir[i]);
            if (matvar == nullptr)
                continue;

            // Oracle: a correctly read variable must have its declared element
            // storage (nbytes) consistent with rank/dims and the element size.
            // If the library handed back data whose declared byte count does
            // not match the product of its own declared dimensions and element
            // size, that is a dims-vs-storage disagreement that no sanitizer
            // flags on its own -- exactly the class of defect behind this set.
            if (matvar->data != nullptr && matvar->rank > 0 &&
                matvar->dims != nullptr && matvar->data_size > 0) {
                size_t nelems = 1;
                bool ovf = false;
                for (int r = 0; r < matvar->rank; r++) {
                    size_t d = matvar->dims[r];
                    if (d != 0 &&
                        nelems > (size_t)-1 / d) { ovf = true; break; }
                    nelems *= d;
                }
                if (!ovf) {
                    size_t want = nelems * matvar->data_size;
                    // Guard overflow of the product itself.
                    if (nelems != 0 && matvar->data_size != 0 &&
                        want / matvar->data_size == nelems) {
                        // Only assert when the library itself claims a positive
                        // nbytes: a mismatch here means the declared dims and
                        // the allocated/declared storage disagree.
                        if (matvar->nbytes != 0 &&
                            matvar->nbytes != want &&
                            !matvar->isComplex) {
                            fprintf(stderr,
                                "[oracle:mat4-dims-nbytes] declared dims*elt=%zu "
                                "but matvar->nbytes=%zu (rank=%d data_size=%zu)\n",
                                want, matvar->nbytes,
                                matvar->rank, matvar->data_size);
                            std::abort();
                        }
                    }
                }
            }

            Mat_VarGetSize(matvar);
            Mat_VarFree(matvar);
        }
    }

    Mat_Close(matfd);
    return 0;
}