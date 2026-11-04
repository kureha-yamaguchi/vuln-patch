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
#include <string>

#include <Eigen/Core>
#include <Eigen/Geometry>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Write the raw fuzzed bytes to a temp file exactly like the reference
    // harness so the recorded PoC remains a valid seed (same bytes->file->read
    // mapping, no re-encoding).
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer_plyreader.%d", getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    if (size)
        fwrite(data, size, 1, fp);
    fclose(fp);

    const std::string fname(filename);

    // ---- NEW ROUTE 1 ----------------------------------------------------
    // Drive the lower-level readHeader() entry point first. This is a public
    // method that parses the PLY header and sets up the cloud layout without
    // (necessarily) going through the full body-read path. Running it before
    // the anchored read gives the fuzzer a distinct route into the region on
    // the fixed build.
    {
        pcl::PLYReader reader;
        pcl::PCLPointCloud2 cloud_hdr;
        Eigen::Vector4f hdr_origin = Eigen::Vector4f::Zero();
        Eigen::Quaternionf hdr_orientation = Eigen::Quaternionf::Identity();
        int hdr_file_version = 0;
        int hdr_data_type = 0;
        unsigned int hdr_data_idx = 0;

        reader.readHeader(fname, cloud_hdr, hdr_origin, hdr_orientation,
                          hdr_file_version, hdr_data_type, hdr_data_idx);
    }

    // ---- NEW ROUTE 2 ----------------------------------------------------
    // Drive the full PolygonMesh read overload. This exercises the mesh-aware
    // parsing path (face/vertex element handling) which the reference blob-only
    // read() does not touch, while still landing inside PLYReader::read.
    {
        pcl::PLYReader reader;
        pcl::PolygonMesh mesh;
        reader.read(fname, mesh);
    }

    // ---- ANCHOR ---------------------------------------------------------
    // Reproduce the known path: the richer read() overload that returns the
    // sensor origin/orientation and file version. This is the exact overload
    // named in the crash stack (ply_io.cpp:626), reached directly rather than
    // via the convenience wrapper used by the reference harness.
    {
        pcl::PLYReader reader;
        pcl::PCLPointCloud2 cloud_blob;
        Eigen::Vector4f origin = Eigen::Vector4f::Zero();
        Eigen::Quaternionf orientation = Eigen::Quaternionf::Identity();
        int ply_version = 0;

        reader.read(fname, cloud_blob, origin, orientation, ply_version, 0);

        // ---- metamorphic oracle ----------------------------------------
        // For any correct implementation the declared point layout must be
        // self-consistent: the serialized blob must contain at least enough
        // bytes to hold the advertised number of points at the advertised
        // point_step. If the reader claims a cloud but the backing buffer is
        // smaller than width*height*point_step, the header-driven size fields
        // disagree with the actual data -- the same class of mismatch that
        // lets read() walk off the end of its buffer.
        const std::uint64_t npoints =
            static_cast<std::uint64_t>(cloud_blob.width) *
            static_cast<std::uint64_t>(cloud_blob.height);
        const std::uint64_t needed =
            npoints * static_cast<std::uint64_t>(cloud_blob.point_step);
        if (cloud_blob.point_step != 0 && npoints != 0) {
            if (cloud_blob.data.size() < needed) {
                fprintf(stderr,
                        "[oracle:ply_layout] declared %llu points * step %u = "
                        "%llu bytes but buffer holds only %zu\n",
                        (unsigned long long)npoints,
                        (unsigned)cloud_blob.point_step,
                        (unsigned long long)needed,
                        cloud_blob.data.size());
                std::abort();
            }
        }
    }

    unlink(filename);
    return 0;
}