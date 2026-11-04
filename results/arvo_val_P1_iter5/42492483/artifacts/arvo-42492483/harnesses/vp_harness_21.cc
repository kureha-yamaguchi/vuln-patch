#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>
#include "fuzzer_temp_file.h"
#include "matio.h"

// The matio build links against and includes HDF5 for MAT v7.3 support.
// Reach the HDF5 dataset-read path (H5D__compact_readvv / H5D__contig_read ->
// H5VM_memcpyvv -> memcpy) directly through the HDF5 public C API, opening the
// raw PoC bytes with the in-memory "core" VFD instead of going through matio's
// Mat_VarRead73 wrapper. This is a distinct route into the crash region.
#include <hdf5.h>

// Recursively iterate every object reachable from loc; for each dataset,
// H5Dread the whole thing into a destination buffer sized from the DATASPACE
// element count. If the on-disk layout message declares a larger extent than
// the dataspace implies, the compact/contiguous read memcpy overruns our
// buffer -- the same root cause as the matio crash, exercised at the raw
// HDF5 layer.
static herr_t visit_cb(hid_t loc_id, const char *name,
                       const H5O_info_t *info, void *op_data)
{
    (void)op_data;
    if (info == NULL || info->type != H5O_TYPE_DATASET)
        return 0;

    hid_t dset = H5Dopen2(loc_id, name, H5P_DEFAULT);
    if (dset < 0)
        return 0;

    hid_t space = H5Dget_space(dset);
    hid_t ftype = H5Dget_type(dset);
    if (space < 0 || ftype < 0) {
        if (space >= 0) H5Sclose(space);
        if (ftype >= 0) H5Tclose(ftype);
        H5Dclose(dset);
        return 0;
    }

    hssize_t npoints = H5Sget_simple_extent_npoints(space);
    size_t tsize = H5Tget_size(ftype);

    // Guard against absurd / invalid sizes so we don't OOM the harness
    // before the library ever runs; keep the real controlling fields
    // (layout size vs. computed element count) in play.
    if (npoints > 0 && tsize > 0 &&
        (unsigned long long)npoints <= (1ULL << 24) &&
        tsize <= (1ULL << 16)) {

        size_t nbytes = (size_t)npoints * tsize;
        if (nbytes > 0 && nbytes <= (size_t)(64 * 1024 * 1024)) {
            // Destination sized from the dataspace, mirroring the matio
            // malloc(nbytes) assumption. H5Dread copies per the layout
            // message; a corrupt/oversized layout overflows this buffer.
            void *buf = calloc(1, nbytes);
            if (buf != NULL) {
                // Read using the file's own datatype so no conversion
                // resizing hides the layout mismatch.
                H5Dread(dset, ftype, H5S_ALL, H5S_ALL, H5P_DEFAULT, buf);

                // Also exercise a fixed-width destination type path, which
                // routes through a different gather/scatter branch.
                if (tsize >= 1) {
                    hid_t mtype = H5Tcopy(H5T_NATIVE_UCHAR);
                    if (mtype >= 0) {
                        // Memory type is 1 byte; HDF5 will still move
                        // layout-sized data through the read path.
                        H5Dread(dset, mtype, H5S_ALL, H5S_ALL,
                                H5P_DEFAULT, buf);
                        H5Tclose(mtype);
                    }
                }
                free(buf);
            }
        }
    }

    H5Tclose(ftype);
    H5Sclose(space);
    H5Dclose(dset);
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static bool inited = false;
    if (!inited) {
        // Silence HDF5's default error printing so the harness stays fast
        // and quiet; the sanitizer still catches real memory faults.
        H5Eset_auto2(H5E_DEFAULT, NULL, NULL);
        inited = true;
    }

    if (size < 8 || size > (size_t)(16 * 1024 * 1024))
        return 0;

    // --- Route 1: raw HDF5 via the in-memory core VFD ---------------------
    // Feed the PoC bytes straight into HDF5's file open (no re-encoding, no
    // length prefix) so a mutated-but-valid HDF5 superblock lands us inside
    // the dataset machinery. The PoC is a MAT v7.3 file, which *is* an HDF5
    // file, so the same bytes are a valid seed for this entry point.
    hid_t fapl = H5Pcreate(H5P_FILE_ACCESS);
    if (fapl >= 0) {
        // backing_store = 0: pure in-memory, no temp file.
        if (H5Pset_fapl_core(fapl, (size_t)(64 * 1024), 0) >= 0) {
            // H5Pset_file_image gives HDF5 our exact bytes as the file image.
            if (H5Pset_file_image(fapl, (void *)data, size) >= 0) {
                hid_t fid = H5Fopen("inmem.h5", H5F_ACC_RDONLY, fapl);
                if (fid >= 0) {
                    // Walk every object; H5Dread each dataset -> drives the
                    // compact/contiguous read path (H5D__compact_readvv,
                    // H5D__contig_read -> H5VM_memcpyvv -> memcpy) directly.
                    H5Ovisit(fid, H5_INDEX_NAME, H5_ITER_NATIVE,
                             visit_cb, NULL);

                    // Also try root-group open/close to exercise H5Gopen path.
                    hid_t root = H5Gopen2(fid, "/", H5P_DEFAULT);
                    if (root >= 0)
                        H5Gclose(root);

                    H5Fclose(fid);
                }
            }
        }
        H5Pclose(fapl);
    }

    // --- Route 2: the same bytes through matio (anchor) -------------------
    // Keep the reference harness's bytes-to-API mapping so the recorded PoC
    // still reaches Mat_VarRead73 on the vulnerable build; on the fixed build
    // this runs after Route 1 has already explored the raw HDF5 path.
    FuzzerTemporaryFile temp_file(data, size);
    mat_t *matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (matfd != nullptr) {
        size_t n = 0;
        Mat_GetDir(matfd, &n);
        Mat_Rewind(matfd);

        matvar_t *matvar = nullptr;
        while ((matvar = Mat_VarReadNextInfo(matfd)) != nullptr) {
            Mat_VarReadDataAll(matfd, matvar);
            Mat_VarFree(matvar);
        }
        Mat_Close(matfd);
    }

    return 0;
}