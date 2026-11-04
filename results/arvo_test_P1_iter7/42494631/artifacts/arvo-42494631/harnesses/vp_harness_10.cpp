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
#include <string>
#include <unistd.h>

#include <Eigen/Core>
#include <Eigen/Geometry>

// Write a buffer to a temp file, return its name (static storage).
static const char *write_temp(const uint8_t *buf, size_t len, int tag) {
  static char filename[256];
  snprintf(filename, sizeof(filename), "/tmp/libfuzzer_h8.%d.%d", getpid(), tag);
  FILE *fp = fopen(filename, "wb");
  if (!fp)
    return nullptr;
  if (len)
    fwrite(buf, len, 1, fp);
  fclose(fp);
  return filename;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  // ---------------------------------------------------------------
  // ROUTE 1 (new entry point): synthesize a binary_big_endian PLY
  // header whose 'element vertex N' count is carved from fuzz bytes
  // and drive it through pcl::PLYReader::readHeader directly, with a
  // body that is independent of N.  This exercises H8: the vertex
  // count is trusted to size cloud_->data; later per-property
  // callbacks assume vertex_count_ < width when writing.
  //
  // We take the FIRST 4 bytes as a big-endian vertex count (full
  // range, unclamped) and the remainder as the binary body.
  // ---------------------------------------------------------------
  if (size >= 4) {
    uint32_t vcount =
        (static_cast<uint32_t>(data[0]) << 24) |
        (static_cast<uint32_t>(data[1]) << 16) |
        (static_cast<uint32_t>(data[2]) << 8)  |
        (static_cast<uint32_t>(data[3]));

    const uint8_t *body = data + 4;
    size_t body_len = size - 4;

    // Build a binary_big_endian header. We declare a few uchar color
    // properties (including red then alpha) so the amend/rgb path and
    // the per-vertex color callbacks are set up, then the trusted
    // vertex count drives the body-read loop.
    std::string hdr;
    hdr += "ply\n";
    hdr += "format binary_big_endian 1.0\n";
    hdr += "element vertex ";
    hdr += std::to_string(vcount);
    hdr += "\n";
    hdr += "property float x\n";
    hdr += "property float y\n";
    hdr += "property float z\n";
    hdr += "property uchar red\n";
    hdr += "property uchar green\n";
    hdr += "property uchar blue\n";
    hdr += "property uchar alpha\n";
    hdr += "end_header\n";

    std::string full = hdr;
    full.append(reinterpret_cast<const char *>(body), body_len);

    const char *fn =
        write_temp(reinterpret_cast<const uint8_t *>(full.data()),
                   full.size(), 1);
    if (fn) {
      pcl::PCLPointCloud2 cloud;
      pcl::PLYReader reader;
      Eigen::Vector4f origin = Eigen::Vector4f::Zero();
      Eigen::Quaternionf orientation = Eigen::Quaternionf::Identity();
      int ply_version = 0;
      int data_type = 0;
      unsigned int data_idx = 0;

      // Public entry point not exercised by the accepted harness set.
      reader.readHeader(fn, cloud, origin, orientation,
                        ply_version, data_type, data_idx, 0);

      // Also push the same synthesized bytes through the full read()
      // so the trusted vertex count drives the actual body parse.
      pcl::PCLPointCloud2 cloud2;
      pcl::PLYReader reader2;
      reader2.read(fn, cloud2);

      unlink(fn);
    }
  }

  // ---------------------------------------------------------------
  // ROUTE 2 (anchor): preserve the reference harness's byte-to-API
  // mapping EXACTLY so the recorded PoC still reaches the known site.
  // Raw (data,size) -> file -> PLYReader::read, verbatim.
  // ---------------------------------------------------------------
  {
    const char *fn = write_temp(data, size, 0);
    if (fn) {
      pcl::PCLPointCloud2 cloud_blob;
      pcl::PLYReader reader;
      reader.read(fn, cloud_blob);
      unlink(fn);
    }
  }

  return 0;
}