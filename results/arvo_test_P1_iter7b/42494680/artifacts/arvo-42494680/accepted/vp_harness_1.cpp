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

// H2: drive the PoC (and its mutations) through the PolygonMesh overload of
// PLYReader::read.  This overload parses into the same cloud_/range_grid_
// state as the PCLPointCloud2 overload and repeats the range_grid remapping
// (memcpy from cloud_->data[(*range_grid_)[i][0] * point_step]).  A fix that
// only hardens the PCLPointCloud2 overload leaves this copy vulnerable.
//
// We keep the reference harness's bytes->API mapping intact: the whole
// (data, size) buffer is written verbatim to a temp file and handed to the
// reader, so the recorded PoC remains a valid seed.  We only diverge in the
// entry point (PolygonMesh instead of PCLPointCloud2) and additionally drive
// the raw PCLPointCloud2 overload so both copy sites of the same range_grid
// state get exercised.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0)
        return 0;

    char filename[256];
    std::snprintf(filename, sizeof(filename), "/tmp/libfuzzer_ply_mesh.%d", getpid());

    FILE *fp = std::fopen(filename, "wb");
    if (!fp)
        return 0;
    if (size)
        std::fwrite(data, 1, size, fp);
    std::fclose(fp);

    // Primary route for H2: the PolygonMesh overload.  This reparses the same
    // file state and performs the range_grid remapping memcpy as well as
    // populating polygons_ from face elements.
    {
        pcl::PolygonMesh mesh;
        pcl::PLYReader reader;
        try {
            reader.read(filename, mesh);
        } catch (...) {
            // library-level rejection of malformed input is fine.
        }
    }

    // Secondary route: the high-level loadPLYFile(PolygonMesh) wrapper, which
    // reaches the same overload through the public free function.
    {
        pcl::PolygonMesh mesh2;
        try {
            pcl::io::loadPLYFile(filename, mesh2);
        } catch (...) {
        }
    }

    // Also drive the PCLPointCloud2 overload on the identical state so the
    // sibling copy site is exercised in the same run.
    {
        pcl::PCLPointCloud2 cloud_blob;
        pcl::PLYReader reader2;
        try {
            reader2.read(filename, cloud_blob);
        } catch (...) {
        }
    }

    unlink(filename);
    return 0;
}