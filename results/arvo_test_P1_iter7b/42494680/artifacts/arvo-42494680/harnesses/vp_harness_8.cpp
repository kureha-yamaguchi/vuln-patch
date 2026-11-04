#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <unistd.h>

#include <pcl/io/ply_io.h>
#include <pcl/conversions.h>
#include <pcl/PolygonMesh.h>
#include <pcl/PCLPointCloud2.h>
#include <pcl/point_cloud.h>
#include <pcl/point_types.h>

// H5: drive PLYReader::read through a vertex element carrying color + list
// properties, so vertexBeginCallback / vertexScalarPropertyCallback write at
// cloud_->data[vertex_count_ * point_step + vertex_offset_before_] with a
// point_step and offsets derived from the fuzzed property declarations, and a
// declared vertex count that need not match the data that follows.

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 4)
    return 0;

  // Carve controlling fields from the fuzz input:
  //  - declared vertex count N (controls resize of cloud_->data)
  //  - a format selector (ascii vs binary little/big endian)
  // Then append the remaining fuzz bytes as the element data/body so that the
  // number of vertex records written can differ from N.
  uint32_t N = (uint32_t)data[0] | ((uint32_t)data[1] << 8);
  // Keep N bounded so resize() does not OOM the fuzzer; still allows a wide
  // range of mismatches between declared count and supplied records.
  N %= 4096u;

  uint8_t fmt_sel = data[2] % 3u;
  const char *fmt;
  switch (fmt_sel) {
    case 0: fmt = "ascii 1.0"; break;
    case 1: fmt = "binary_little_endian 1.0"; break;
    default: fmt = "binary_big_endian 1.0"; break;
  }

  const uint8_t *payload = data + 3;
  size_t payload_size = size - 3;

  // Build a PLY header that forces the vertex-property / color / list branches
  // of the vertex callbacks, which is the site this harness targets (H5).
  std::string ply;
  ply += "ply\n";
  ply += "format ";
  ply += fmt;
  ply += "\n";
  ply += "element vertex ";
  ply += std::to_string((unsigned)N);
  ply += "\n";
  ply += "property float x\n";
  ply += "property float y\n";
  ply += "property float z\n";
  ply += "property uchar red\n";
  ply += "property uchar green\n";
  ply += "property uchar blue\n";
  ply += "property uchar alpha\n";
  ply += "property list uchar float extra\n";
  ply += "end_header\n";

  // Splice the raw fuzz bytes as the element body. The fuzzer owns these bytes,
  // so the number / shape of records can diverge from the declared count N,
  // and list-length bytes are fuzzer-controlled.
  std::string file_contents = ply;
  file_contents.append(reinterpret_cast<const char *>(payload), payload_size);

  // Write to a temp file with a .ply extension so the reader's extension check
  // walks a well-formed path (avoids odd paths through path/extension logic).
  char filename[256];
  std::snprintf(filename, sizeof(filename), "/tmp/ply_h5_%d.ply", (int)getpid());

  FILE *fp = std::fopen(filename, "wb");
  if (!fp)
    return 0;
  if (!file_contents.empty())
    std::fwrite(file_contents.data(), 1, file_contents.size(), fp);
  std::fclose(fp);

  // Drive the real public API into PLYReader::read along the vertex-property
  // route. Use the std::string overload with an explicit offset argument.
  {
    pcl::PCLPointCloud2 cloud_blob;
    pcl::PLYReader reader;
    Eigen::Vector4f origin = Eigen::Vector4f::Zero();
    Eigen::Quaternionf orientation = Eigen::Quaternionf::Identity();
    int ply_version = 0;
    // read(path, cloud, origin, orientation, version, offset)
    reader.read(std::string(filename), cloud_blob, origin, orientation,
                ply_version, 0);
  }

  // Sibling route: run the same bytes through the simpler overload as well, to
  // exercise the convenience entry point into the same parsed state.
  {
    pcl::PCLPointCloud2 cloud_blob2;
    pcl::PLYReader reader2;
    reader2.read(std::string(filename), cloud_blob2, 0);
  }

  unlink(filename);
  return 0;
}