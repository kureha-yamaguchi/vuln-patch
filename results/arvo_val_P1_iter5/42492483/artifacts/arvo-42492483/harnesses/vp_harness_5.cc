#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

// Public HDF5 C API (the project links libhdf5; these are its public headers).
#include "hdf5.h"

// Iterate every object in the file; for each dataset, read its full contents
// into a buffer sized from the dataspace's element count * datatype size.
// If the dataset's on-disk layout message declares a larger extent than the
// dataspace implies (the H5 root cause), H5Dread's compact/contiguous copy
// overflows this destination buffer -- reaching H5D__compact_readvv /
// H5VM_memcpyvv / memcpy along the raw-HDF5 route, independent of matio.
static herr_t visit_cb(hid_t root, const char *name, const H5O_info_t *info,
                       void *op_data) {
    (void)op_data;
    if (info == NULL || info->type != H5O_TYPE_DATASET)
        return 0;

    hid_t dset = H5Dopen2(root, name, H5P_DEFAULT);
    if (dset < 0)
        return 0;

    hid_t space = H5Dget_space(dset);
    hid_t dtype = H5Dget_type(dset);
    if (space < 0 || dtype < 0) {
        if (space >= 0) H5Sclose(space);
        if (dtype >= 0) H5Tclose(dtype);
        H5Dclose(dset);
        return 0;
    }

    // Element count from the dataspace, as a well-behaved reader would compute.
    hssize_t npoints = H5Sget_simple_extent_npoints(space);
    size_t tsize = H5Tget_size(dtype);

    if (npoints > 0 && tsize > 0) {
        // Cap total allocation to keep per-input work small and avoid OOM on
        // huge-but-legal dataspaces; the overflow we hunt comes from the layout
        // message exceeding this dataspace-derived size, not from the size itself.
        size_t nel = (size_t)npoints;
        size_t total;
        bool overflow = __builtin_mul_overflow(nel, tsize, &total);
        if (!overflow && total <= (size_t)(64 * 1024 * 1024)) {
            void *buf = calloc(nel, tsize);
            if (buf != NULL) {
                // Read the whole dataset in its native type. A correct HDF5
                // implementation copies exactly `total` bytes into `buf`.
                H5Dread(dset, dtype, H5S_ALL, H5S_ALL, H5P_DEFAULT, buf);
                free(buf);
            }
        }
    }

    H5Sclose(space);
    H5Tclose(dtype);
    H5Dclose(dset);
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Initialise the HDF5 library once and silence its error printing so the
    // harness stays fast and clean on malformed inputs.
    static bool initialised = false;
    if (!initialised) {
        H5open();
        H5Eset_auto2(H5E_DEFAULT, NULL, NULL);
        initialised = true;
    }

    if (size < 8)
        return 0;

    // Open the fuzz bytes directly as an HDF5 file via the in-memory core VFD.
    // This drives the raw-HDF5 read path (H5Dread -> H5D__*_read) rather than
    // the matio wrapper -- the H5 sibling route for the dims-vs-layout bug.
    hid_t fapl = H5Pcreate(H5P_FILE_ACCESS);
    if (fapl < 0)
        return 0;

    // backing_store = 0: pure in-memory, no temp file.
    if (H5Pset_fapl_core(fapl, (size_t)(64 * 1024), (hbool_t)0) < 0) {
        H5Pclose(fapl);
        return 0;
    }
    if (H5Pset_file_image(fapl, (void *)data, size) < 0) {
        H5Pclose(fapl);
        return 0;
    }

    // A unique in-core name; no actual file is created with backing_store=0.
    hid_t file = H5Fopen("in-mem.h5", H5F_ACC_RDONLY, fapl);
    H5Pclose(fapl);
    if (file < 0)
        return 0;

    // Walk every object; read every dataset encountered. This exercises
    // compact AND contiguous layout datasets reached via the public read API.
    H5Ovisit(file, H5_INDEX_NAME, H5_ITER_NATIVE, visit_cb, NULL);

    H5Fclose(file);
    return 0;
}