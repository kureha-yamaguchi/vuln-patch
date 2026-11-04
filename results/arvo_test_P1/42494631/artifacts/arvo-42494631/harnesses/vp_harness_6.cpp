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

#include <Eigen/Core>
#include <Eigen/Geometry>

// Sibling-route harness for the amendProperty heap-buffer-overflow.
//
// Root cause: pcl::PLYReader::amendProperty() searches cloud_->fields for a
// property named `old_name`, guards the "not found" case only with assert()
// (compiled out in release / OSS-Fuzz builds), and then unconditionally
// dereferences the reverse-iterator `finder`.  When the PLY header names a
// property-rename / amend relation whose `old_name` is not present in
// cloud_->fields, `finder == rend()` and `finder->name` reads past the
// vector's storage.
//
// The reference harness reaches this only through PLYReader::read().  This
// harness instead drives the SAME bytes through the public PLYReader::readHeader()
// entry point (a header-only parse path that read() wraps), which still funnels
// into parse() -> parse_scalar_property_definition<T>() ->
// scalarPropertyDefinitionCallback -> amendProperty, opening a distinct route
// into the region.  We also exercise the generic read() path afterwards so, on a
// fixed build where the overflow is gone, mutations explore both entry points.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0)
    return 0;

  // Materialise the fuzz bytes verbatim into a temp file (same bytes->API
  // mapping the reference harness uses, so the recorded PoC stays valid).
  char filename[256];
  std::snprintf(filename, sizeof(filename), "/tmp/libfuzzer_readhdr.%d", getpid());

  FILE *fp = std::fopen(filename, "wb");
  if (!fp)
    return 0;
  if (size)
    std::fwrite(data, 1, size, fp);
  std::fclose(fp);

  // --- Route 1: PLYReader::readHeader(), the uncovered public entry point. ---
  {
    pcl::PCLPointCloud2 cloud;
    pcl::PLYReader reader;
    Eigen::Vector4f origin = Eigen::Vector4f::Zero();
    Eigen::Quaternionf orientation = Eigen::Quaternionf::Identity();
    int ply_version = 0;
    int data_type = 0;
    unsigned int data_idx = 0;
    const int offset = 0;

    // readHeader(file, cloud, origin, orientation, ply_version, data_type,
    //            data_idx, offset)
    reader.readHeader(filename, cloud, origin, orientation,
                      ply_version, data_type, data_idx, offset);
  }

  // --- Route 2: full read() path (shares parse() -> amendProperty). ---
  {
    pcl::PCLPointCloud2 cloud_blob;
    pcl::PLYReader reader2;
    reader2.read(filename, cloud_blob);
  }

  std::unlink(filename);
  return 0;
}