#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <unistd.h>

#include <pcl/io/ply_io.h>
#include <pcl/conversions.h>
#include <pcl/PolygonMesh.h>
#include <pcl/PCLPointCloud2.h>
#include <pcl/point_cloud.h>
#include <pcl/point_types.h>

// H5: drive bytes into pcl::PLYReader::readHeader, which delegates to
// pcl::io::ply::ply_parser::parse. This is a different public entry point
// from the reference harness's reader.read(): readHeader sets up
// vertex_count_/offset state and installs the scalar property callbacks that
// feed the overflowing memcpy, and parse() iterates the declared element/
// property layout. Reaching it directly (not via read()) opens a new route
// into the region while keeping the exact byte->file->API mapping that makes
// the recorded PoC a valid seed.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Keep the reference harness's byte-to-API mapping EXACTLY:
    // the whole (data,size) buffer is written verbatim to a temp file and
    // handed to the PLYReader. No prefix consumed, no re-encoding.
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer_h5.%d", getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    if (size)
        fwrite(data, 1, size, fp);
    fclose(fp);

    // Route A (new entry point): drive the same bytes through readHeader,
    // which calls ply_parser::parse and installs vertex scalar property
    // callbacks. On the vulnerable build this reaches the overflowing
    // vertexScalarPropertyCallback<...> memcpy exactly as the PoC does, but
    // along the readHeader/parse path rather than the full read() path.
    try {
        pcl::PCLPointCloud2 cloud_blob;
        Eigen::Vector4f origin = Eigen::Vector4f::Zero ();
        Eigen::Quaternionf orientation = Eigen::Quaternionf::Identity ();
        int ply_version = 0;
        int data_type = 0;
        unsigned int data_idx = 0;

        pcl::PLYReader reader;
        reader.readHeader (filename, cloud_blob, origin, orientation,
                           ply_version, data_type, data_idx, 0);

        // Route B (re-entrant / sibling use): if the header parsed, exercise
        // the full read() path too on a fresh reader & cloud. This drives the
        // same declared-count-vs-actual-values mismatch through the complete
        // reader pipeline, giving the fuzzer a second deeper consumer of the
        // same parsed state to mutate toward.
        pcl::PCLPointCloud2 cloud_blob2;
        pcl::PLYReader reader2;
        reader2.read (filename, cloud_blob2);
    } catch (...) {
        unlink(filename);
        return 0;
    }

    unlink(filename);
    return 0;
}