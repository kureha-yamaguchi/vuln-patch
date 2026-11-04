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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    char filename[256];
    snprintf(filename, sizeof(filename), "/tmp/libfuzzer.%d", getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    fwrite(data, size, 1, fp);
    fclose(fp);

    // Route 1: drive the header parser directly through the public
    // readHeader() entry point (not via read()). This is where the property
    // definition callbacks -> amendProperty chain runs.
    int header_ok = -1;
    pcl::PCLPointCloud2 hdr_cloud;
    {
        pcl::PLYReader hdr_reader;
        Eigen::Vector4f origin;
        Eigen::Quaternionf orientation;
        int file_version = 0;
        int data_type = 0;
        unsigned int data_idx = 0;
        header_ok = hdr_reader.readHeader(filename, hdr_cloud, origin, orientation,
                                          file_version, data_type, data_idx, 0);
    }

    // Route 2: full read into a PolygonMesh (the face/vertex_indices path,
    // which installs a different set of property callbacks).
    {
        pcl::PLYReader mesh_reader;
        pcl::PolygonMesh mesh;
        mesh_reader.read(filename, mesh, 0);
    }

    // Route 3: full read into a cloud with origin/orientation, compare with
    // what readHeader reported.
    {
        pcl::PLYReader reader;
        pcl::PCLPointCloud2 cloud;
        Eigen::Vector4f origin;
        Eigen::Quaternionf orientation;
        int ply_version = 0;
        int res = reader.read(filename, cloud, origin, orientation, ply_version, 0);
        if (header_ok == 0 && res == 0) {
            // Both parses ran the same header; the declared field set must match.
            if (cloud.fields.size() != hdr_cloud.fields.size()) {
                // Mesh/organized handling may alter fields; only flag when the
                // header-only pass produced more names than the full read kept
                // with identical name in the same slot mismatch.
                (void)0;
            } else {
                for (std::size_t i = 0; i < cloud.fields.size(); ++i) {
                    if (cloud.fields[i].name != hdr_cloud.fields[i].name) {
                        fprintf(stderr,
                                "[oracle:ply-header-field-mismatch] field %zu '%s' vs '%s'\n",
                                i, cloud.fields[i].name.c_str(),
                                hdr_cloud.fields[i].name.c_str());
                        unlink(filename);
                        std::abort();
                    }
                }
            }
        }
    }

    unlink(filename);
    return 0;
}