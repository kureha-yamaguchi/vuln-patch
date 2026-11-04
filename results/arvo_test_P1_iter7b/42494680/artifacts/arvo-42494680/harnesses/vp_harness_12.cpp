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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // Build a PLY container with a face element so the face-list callbacks run,
    // then splice the fuzz bytes into the body. The fuzzer owns N, K and all
    // the face vertex_indices values (including ones that exceed N).
    static const char header[] =
        "ply\n"
        "format ascii 1.0\n"
        "element vertex 3\n"
        "property float x\n"
        "property float y\n"
        "property float z\n"
        "element face 2\n"
        "property list uchar int vertex_indices\n"
        "end_header\n";

    const size_t hlen = sizeof(header) - 1;

    // Compose header + fuzz payload into one in-file buffer.
    // We write to a temp file because PLYReader::read takes a path. The fuzz
    // bytes become the ascii body: they decide the vertex coords and, crucially,
    // the face vertex_indices lists, giving the fuzzer full control over the
    // indices that H6 stores into polygons_ without bounds checking.
    char filename[256];
    sprintf(filename, "/tmp/libfuzzer_h6.%d", (int)getpid());

    FILE *fp = fopen(filename, "wb");
    if (!fp)
        return 0;
    fwrite(header, 1, hlen, fp);
    if (size)
        fwrite(data, 1, size, fp);
    fclose(fp);

    // ROUTE 1 (new, unexercised): PolygonMesh overload of PLYReader::read.
    // This parses into the same cloud_/range_grid_/polygons_ state and drives
    // faceListPropertyBeginCallback / faceListPropertyContentCallback, the H6
    // site. No accepted harness calls this overload.
    {
        pcl::PLYReader reader;
        pcl::PolygonMesh mesh;
        int res = reader.read(filename, mesh);

        if (res >= 0) {
            // Drive the parsed face indices through a real library consumer:
            // convert the mesh's blob to a typed cloud. This exercises the
            // trust-the-sizes path (fromPCLPointCloud2 uses the blob's width/
            // height/point_step/data) on a cloud whose face indices and data
            // sizing both came from the file. We only *read* via the library;
            // we invent no invariant of our own.
            pcl::PointCloud<pcl::PointXYZ> cloud;
            pcl::fromPCLPointCloud2(mesh.cloud, cloud);

            // Touch the polygons the library produced so their storage is
            // actually read back (keeps the parsed state live, no asserts).
            std::size_t acc = 0;
            for (const auto &poly : mesh.polygons) {
                acc += poly.vertices.size();
                for (std::size_t j = 0; j < poly.vertices.size(); ++j)
                    acc += poly.vertices[j];
            }
            (void)acc;
        }
    }

    // ROUTE 2 (anchor): also exercise the PCLPointCloud2 overload on the same
    // bytes so the recorded PoC still reaches its original site when replayed.
    {
        pcl::PLYReader reader2;
        pcl::PCLPointCloud2 cloud_blob;
        reader2.read(filename, cloud_blob);
    }

    unlink(filename);
    return 0;
}