#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <vector>

#include "fuzzer_temp_file.h"
#include "matio.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    // Keep the reference harness's byte-to-API mapping exactly: the whole
    // (data,size) buffer becomes the MAT file passed to Mat_Open.
    FuzzerTemporaryFile temp_file(data, size);

    mat_t* matfd = Mat_Open(temp_file.filename(), MAT_ACC_RDONLY);
    if (matfd == nullptr) {
        return 0;
    }

    // New route into the region: enumerate the directory, then drive each
    // variable through Mat_VarReadInfo + Mat_VarRead, which go
    //   Mat_VarRead -> ReadData -> Mat_VarRead73 -> H5Dread -> H5VM_memcpyvv
    // This is a distinct public entry path from the reference harness's
    // Mat_VarReadNextInfo / Mat_VarReadDataAll chain.
    size_t n = 0;
    char** dir = Mat_GetDir(matfd, &n);

    if (dir != nullptr && n > 0) {
        for (size_t i = 0; i < n; i++) {
            const char* name = dir[i];
            if (name == nullptr) {
                continue;
            }

            // Mat_VarReadInfo populates matvar metadata (dims, class_type,
            // data_type, internal->hdf5_name/id) without reading the data.
            matvar_t* info = Mat_VarReadInfo(matfd, name);
            if (info != nullptr) {
                Mat_VarFree(info);
            }

            // Mat_VarRead parses info again and then calls ReadData ->
            // Mat_VarRead73, performing the dims-sized allocation and the
            // H5Dread copy. A dataset whose HDF5 layout describes more bytes
            // than the dims-derived allocation overflows in H5VM_memcpyvv here.
            matvar_t* var = Mat_VarRead(matfd, name);
            if (var != nullptr) {
                Mat_VarFree(var);
            }
        }
    }

    Mat_Close(matfd);

    return 0;
}