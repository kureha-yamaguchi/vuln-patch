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

// Report a broken invariant on a cloud the library said it loaded
// successfully: its data buffer must hold width*height points.
static void checkCloudInvariant(const pcl::PCLPointCloud2 &c, const char *tag) {
  const std::uint64_t need = static_cast<std::uint64_t>(c.width) *
                             static_cast<std::uint64_t>(c.height) *
                             static_cast<std::uint64_t>(c.point_step);
  if (need > c.data.size()) {
    fprintf(stderr,
            "[oracle:%s] width*height*point_step=%llu exceeds data.size()=%zu\n",
            tag, (unsigned long long)need, c.data.size());
    std::abort();
  }
  for (const auto &f : c.fields) {
    if (c.width * c.height == 0)
      break;
    const std::uint64_t end = static_cast<std::uint64_t>(f.offset) +
                              static_cast<std::uint64_t>(f.count) *
                                  pcl::getFieldSize(f.datatype);
    if (end > c.point_step && f.count > 0) {
      fprintf(stderr,
              "[oracle:%s] field '%s' ends at %llu beyond point_step %u\n",
              tag, f.name.c_str(), (unsigned long long)end, c.point_step);
      std::abort();
    }
  }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  char filename[256];
  snprintf(filename, sizeof(filename), "/tmp/libfuzzer.%d", getpid());

  FILE *fp = fopen(filename, "wb");
  if (!fp)
    return 0;
  fwrite(data, size, 1, fp);
  fclose(fp);

  const std::string fname(filename);

  // 1) New route: header-only parse through the public readHeader entry.
  {
    pcl::PLYReader reader;
    pcl::PCLPointCloud2 hdr;
    Eigen::Vector4f origin;
    Eigen::Quaternionf orientation;
    int ply_version = 0, data_type = 0;
    unsigned int data_idx = 0;
    try {
      reader.readHeader(fname, hdr, origin, orientation, ply_version,
                        data_type, data_idx, 0);
    } catch (...) {
    }
  }

  // 2) New route: free-function loader (drives PLYReader::read internally).
  pcl::PCLPointCloud2 cloud;
  int rc = -1;
  try {
    rc = pcl::io::loadPLYFile(fname, cloud);
  } catch (...) {
    rc = -1;
  }

  if (rc == 0) {
    checkCloudInvariant(cloud, "loadPLYFile");
    // Convert to a typed cloud: consumes field offsets/point_step produced
    // by the vertex callbacks.
    try {
      pcl::PointCloud<pcl::PointXYZ> xyz;
      pcl::fromPCLPointCloud2(cloud, xyz);
      if (xyz.size() != static_cast<std::size_t>(cloud.width) * cloud.height &&
          pcl::getFieldIndex(cloud, "x") != -1 &&
          pcl::getFieldIndex(cloud, "y") != -1 &&
          pcl::getFieldIndex(cloud, "z") != -1) {
        fprintf(stderr, "[oracle:fromPCLPointCloud2] size %zu != %u*%u\n",
                xyz.size(), cloud.width, cloud.height);
        std::abort();
      }
      pcl::PointCloud<pcl::PointXYZRGBA> rgba;
      pcl::fromPCLPointCloud2(cloud, rgba);
    } catch (...) {
    }
  }

  // 3) Mesh route: face elements go through polygon callbacks while the
  //    vertex callbacks (scalar/list/color/alpha) write into mesh.cloud.
  {
    pcl::PLYReader reader;
    pcl::PolygonMesh mesh;
    int mrc = -1;
    try {
      mrc = reader.read(fname, mesh);
    } catch (...) {
      mrc = -1;
    }
    if (mrc == 0) {
      checkCloudInvariant(mesh.cloud, "read_mesh");
      const std::uint64_t nv =
          static_cast<std::uint64_t>(mesh.cloud.width) * mesh.cloud.height;
      for (const auto &poly : mesh.polygons) {
        for (auto idx : poly.vertices) {
          (void)idx;
          (void)nv;
        }
      }
    }
  }

  // 4) Same buffer via the PLY loader into a PolygonMesh free function.
  {
    pcl::PolygonMesh mesh2;
    try {
      if (pcl::io::loadPLYFile(fname, mesh2) == 0)
        checkCloudInvariant(mesh2.cloud, "loadPLYFile_mesh");
    } catch (...) {
    }
  }

  unlink(filename);
  return 0;
}