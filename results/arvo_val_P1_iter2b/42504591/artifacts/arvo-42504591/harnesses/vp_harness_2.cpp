#include <pcl/io/ply_io.h>
#include <pcl/conversions.h>
#include <pcl/PolygonMesh.h>
#include <pcl/PCLPointCloud2.h>
#include <pcl/point_cloud.h>
#include <pcl/point_types.h>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <unistd.h>

#include <Eigen/Core>
#include <Eigen/Geometry>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    // Mirror the reference harness's bytes->file mapping exactly so the recorded
    // PoC remains a valid seed: raw bytes written to a temp file, no re-encoding.
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer.%d", getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    fwrite(data, size, 1, fp);
    fclose(fp);

    // NEW ROUTE: drive the parse through the public readHeader() entry point
    // directly (not reader.read()), exercising the header-parse + scalar property
    // callback path on its own. readHeader allocates cloud_->data based on the
    // parsed "element vertex N" count and point_step; the scalar property
    // callbacks then memcpy into it. This is the under-fuzzed route named in the
    // crash stack (#11 readHeader) reached without the full read() wrapper.
    {
        pcl::PCLPointCloud2 cloud_blob;
        pcl::PLYReader reader;
        Eigen::Vector4f origin;
        Eigen::Quaternionf orientation;
        int ply_version = 0;
        int data_type = 0;
        unsigned int data_idx = 0;

        int ret = reader.readHeader (filename, cloud_blob, origin, orientation,
                                     ply_version, data_type, data_idx, 0);

        // Oracle: after a successful header read, the amount of vertex data the
        // parser intends to write is width * height * point_step. Any correct
        // implementation must have allocated at least that many bytes in
        // cloud_->data, otherwise the scalar-property memcpy walks off the end.
        // (This catches a fix that merely silenced the sanitizer symptom while
        //  still mis-sizing the buffer.)
        if (ret >= 0)
        {
            const unsigned long long cells =
                static_cast<unsigned long long>(cloud_blob.width) *
                static_cast<unsigned long long>(cloud_blob.height);
            const unsigned long long needed =
                cells * static_cast<unsigned long long>(cloud_blob.point_step);
            const unsigned long long have =
                static_cast<unsigned long long>(cloud_blob.data.size());

            // Only flag when a real, non-degenerate mismatch exists: header
            // claims vertices and a nonzero per-point stride, but the data
            // buffer is too small to hold them.
            if (cloud_blob.point_step > 0 && cells > 0 && needed > have)
            {
                fprintf(stderr,
                        "[oracle:ply-vertex-buffer-undersized] "
                        "width*height*point_step=%llu > data.size()=%llu\n",
                        needed, have);
                std::abort();
            }
        }
    }

    // SECOND PASS: re-drive the same bytes through the full public read() path
    // (the anchored route that reproduces the known crash). On the vulnerable
    // build the first-pass readHeader already reached the crash site; on a fixed
    // build this exercises read() so mutations keep exploring the region.
    {
        pcl::PCLPointCloud2 cloud_blob;
        pcl::PLYReader reader;
        reader.read (filename, cloud_blob);
    }

    unlink(filename);
    return 0;
}